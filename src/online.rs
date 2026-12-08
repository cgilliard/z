//! A wallet online: reached at the nodes that stand between wallets,
//! and paying and paid through them ([`crate::sealed`],
//! [`crate::relay`]).
//!
//! # Being reached
//!
//! The wallet has an id, of its key that signs, which is of its seed
//! ([`crate::sealed::identity`]). It makes a key to seal to, and an
//! announcement of it, and makes them anew every so often
//! ([`RENEW`]); a key is kept for as long as an announcement of it
//! holds, so that what was sealed to it a while ago is still opened.
//! To each node it is reached at it says, every so often
//! ([`SAY_EVERY`]), that it is there (SESSION): and where the node
//! holds another announcement than the last, the node asks for the
//! last of it.
//!
//! While no consensus file names relays, the nodes a wallet is
//! reached at are the seeds: all of them, where they are no more than
//! three ([`crate::sealed::reached_points`]).
//!
//! # Paying
//!
//! A payment to a wallet's id is a slate ([`crate::slate`]) that goes
//! there and back:
//!
//! 1. The wallet that pays asks a node the other is reached at for its
//!    announcement (GET_ANNOUNCE), and then for the announcement itself,
//!    which it checks is of that id.
//! 2. It seals the slate to it, with a key to seal the answer to, made
//!    for this payment alone, and offers it to that node (OFFER), which
//!    asks for it and offers it on to the wallet that is paid.
//! 3. That wallet answers the slate, as it answers one that it is given
//!    in a file, and seals the answer back, signed: it is offered to the
//!    node, which passes it back to whoever offered the slate.
//! 4. The wallet that pays opens the answer, holds it to be of the
//!    wallet that it pays, and finishes the payment: the transaction
//!    goes to the node, and to the network.
//!
//! A node that does not have the wallet, or does not answer, is passed
//! over for the next that the wallet is reached at; and when there is
//! none, the payment is given up, and nothing is spent.
//!
//! Nothing here sends anything: each thing done says what is to be
//! sent, and to whom ([`Out`]), and what the wallet is to do
//! ([`Event`]). So the whole of it runs in a test with no network.

use crate::hash::Digest;
use crate::mldsa;
use crate::mlkem;
use crate::relay::Notice;
use crate::sealed::{self, Announced, KIND_SLATE};
use crate::slate::Slate;
use crate::sync::Object;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// How often, in milliseconds, a wallet says to each node it is
/// reached at that it is there.
pub const SAY_EVERY: u64 = 30_000;
/// How often a new key to seal to is made, and announced.
pub const RENEW: u64 = 30 * 60_000;
/// How long an announcement holds, in milliseconds: and a key to seal
/// to is kept as long.
pub const LASTS: u64 = 2 * 3600 * 1000;
/// How long each step of a payment is waited for before the node is
/// passed over for the next.
pub const WAIT: u64 = 20_000;
/// How long what this wallet gives is kept to be asked for: a sealed
/// message, or an answer.
pub const KEPT: u64 = 300_000;

/// What is to be sent, to whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
	/// "The wallet `id` is here, and what it last announced has this
	/// number, hash and length."
	Session(SocketAddr, Digest, u64, Digest, u32),
	/// "What has the wallet `id` announced?"
	GetAnnounce(SocketAddr, Digest),
	/// "Here is a sealed message, of this id and length, for `whom`."
	Offer(SocketAddr, Digest, Digest, u32),
	Notice(SocketAddr, Digest, Notice),
	/// Asked for of that node: an announcement, by its hash, or a sealed
	/// message, by its id.
	Fetch(SocketAddr, Object, Digest),
}

/// What the wallet is to do, or be told of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
	/// A slate came, to be answered: its answer is to be given back
	/// ([`Online::answer`]) with what is said here of it.
	Asked(Asked),
	/// The answer to a slate that this wallet began came, from the
	/// wallet of the id it was sent to: the payment is to be finished.
	Answered(Slate, Digest),
	/// A payment was passed on to the wallet it is to.
	Passed(Slate, Digest),
	/// A payment was given up, and why.
	Failed(Slate, Digest, String),
	/// Another node has announced this wallet at a node, since this
	/// one did: two copies of one wallet are running.
	Twin(SocketAddr),
	/// (Of the node, not the wallet: given along ways.) A transaction
	/// that came at the end of a way through this node, to be pooled and
	/// told of as its own, and answered down the way ([`crate::way::PUBLISH`]).
	Publish((SocketAddr, u64), Vec<u8>),
	/// What became of a transaction of the wallet's that it gave to a
	/// relay to be told of: its id, and whether the relay took it.
	Published(Digest, bool),
}

/// A slate that came, and how its answer goes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
	pub slate: Slate,
	/// The key its answer is sealed to, the id of the message it came
	/// in, and the node it came by.
	pub reply: Vec<u8>,
	pub id: Digest,
	pub by: SocketAddr,
}

/// How far a payment has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
	/// Begun, and nothing asked yet.
	Begun,
	/// Its announcement is asked of a node.
	Looking,
	/// And is being fetched, by its hash.
	Fetching(Digest),
	/// The slate, sealed, is offered: by its id.
	Offered(Digest),
	/// And passed on to the wallet.
	Passed(Digest),
}

/// A payment being made.
struct Paying {
	to: Digest,
	slate: Slate,
	/// The nodes the wallet is reached at, and which of them is tried.
	nodes: Vec<SocketAddr>,
	tried: usize,
	stage: Stage,
	/// When the stage began.
	at: u64,
	/// The key the answer is to be sealed to.
	reply: Option<mlkem::SecretKey>,
}

/// A node this wallet is reached at: the number of the announcement it
/// holds, and when it was last told that the wallet is there.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
	pub held: u64,
	pub said: u64,
	/// Whether it ever said what it holds.
	pub answered: bool,
}

/// A wallet online.
pub struct Online {
	identity: mldsa::SecretKey,
	id: Digest,
	/// The keys to seal to, the newest first, each with when it was
	/// made.
	keys: Vec<(mlkem::SecretKey, u64)>,
	/// The last announcement, its hash and number, and when it holds
	/// until (in seconds since 1970); and the same, said along each way
	/// that the wallet is reached by, by the way's number.
	announce: Arc<Vec<u8>>,
	hash: Digest,
	seq: u64,
	expires: u64,
	bound: HashMap<u64, Arc<Vec<u8>>>,
	points: HashMap<SocketAddr, Point>,
	paying: Vec<Paying>,
	/// What this wallet gives, to be asked for: by id, with when it
	/// was made.
	giving: HashMap<Digest, (Arc<Vec<u8>>, u64)>,
	/// The messages that came, and when: each is taken once.
	taken: HashMap<Digest, u64>,
	/// Whether another node was told of, as announcing this wallet.
	twin: bool,
}

/// 64 random bytes, for a key to seal to; or none, if the system
/// gives none.
fn chance64(chance: &mut impl FnMut() -> Option<[u8; 32]>) -> Option<[u8; 64]> {
	let (a, b) = (chance()?, chance()?);
	let mut both = [0; 64];
	both[..32].copy_from_slice(&a);
	both[32..].copy_from_slice(&b);
	Some(both)
}

impl Online {
	/// A wallet online whose key that signs is `identity`, at the time
	/// `now` (in milliseconds): `chance` gives random bytes.
	pub fn new(
		identity: mldsa::SecretKey,
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> Option<Self> {
		let id = sealed::id_of(identity.public_key());
		let mut online = Self {
			identity,
			id,
			keys: Vec::new(),
			announce: Arc::new(Vec::new()),
			hash: [0; 32],
			seq: 0,
			expires: 0,
			bound: HashMap::new(),
			points: HashMap::new(),
			paying: Vec::new(),
			giving: HashMap::new(),
			taken: HashMap::new(),
			twin: false,
		};
		online.renew(now, chance)?;
		Some(online)
	}

	/// The wallet's id.
	pub fn id(&self) -> Digest {
		self.id
	}

	/// The number of the last announcement.
	pub fn seq(&self) -> u64 {
		self.seq
	}

	/// The nodes this wallet is reached at, and what each holds.
	pub fn points(&self) -> &HashMap<SocketAddr, Point> {
		&self.points
	}

	/// How many payments are being made.
	pub fn paying(&self) -> usize {
		self.paying.len()
	}

	/// Makes another key to seal to, and announces it: of a number
	/// that is the time, so that it is higher than any made before,
	/// even by this wallet before it was started again.
	fn renew(&mut self, now: u64, chance: &mut impl FnMut() -> Option<[u8; 32]>) -> Option<()> {
		let key = mlkem::keygen(&chance64(chance)?);
		let seq = now.max(self.seq + 1);
		let kyber = key.public_key().try_into().expect("a key to seal to");
		let expires = (now + LASTS) / 1000;
		let announce = sealed::announce(&self.identity, kyber, (seq, expires), 0);
		self.hash = sealed::announce_hash(&announce);
		self.announce = Arc::new(announce);
		(self.seq, self.expires) = (seq, expires);
		self.bound.clear();
		self.keys.insert(0, (key, now));
		Some(())
	}

	/// The wallet's key that signs: which, of a node that relays, is the
	/// key that the consensus file knows it by ([`crate::onion`]).
	pub fn identity(&self) -> &mldsa::SecretKey {
		&self.identity
	}

	/// The last announcement, as it is said along the way of the number
	/// `bind` ([`sealed::Announced::bind`]): made once for each way.
	pub fn bound(&mut self, bind: u64) -> Arc<Vec<u8>> {
		let (identity, seq, expires) = (&self.identity, self.seq, self.expires);
		let kyber = self.keys.first().map(|(key, _)| key.public_key().to_vec());
		let made = self.bound.entry(bind).or_insert_with(|| {
			let kyber = kyber.as_deref().and_then(|kyber| kyber.try_into().ok());
			let kyber = kyber.expect("a key to seal to");
			Arc::new(sealed::announce(identity, kyber, (seq, expires), bind))
		});
		Arc::clone(made)
	}

	/// The node at `point` holds nothing of the wallet that it knows of,
	/// as when the way that the wallet is reached there by is made anew:
	/// it is told that the wallet is there at the next look, as a node it
	/// was never told.
	pub fn unreached(&mut self, point: &SocketAddr) {
		self.points.remove(point);
	}

	/// What this wallet gives of what is asked for by `id`: its
	/// announcement, by its hash, or a message that it sealed.
	pub fn object(&self, id: &Digest) -> Option<Arc<Vec<u8>>> {
		if *id == self.hash {
			return Some(Arc::clone(&self.announce));
		}
		self.giving.get(id).map(|giving| Arc::clone(&giving.0))
	}

	/// What is to be done at the time `now`, when the nodes the wallet
	/// is reached at are `nodes`: a new key made, if one is due; each
	/// told that the wallet is there, if it is due; and a payment whose
	/// step has not come passed on to the next node, or given up.
	pub fn tick(
		&mut self,
		nodes: &[SocketAddr],
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> (Vec<Out>, Vec<Event>) {
		let (mut out, mut events) = (Vec::new(), Vec::new());
		let renewed = self.keys.first().map_or(0, |key| key.1);
		if now.saturating_sub(renewed) >= RENEW {
			let _ = self.renew(now, chance);
		}
		self.keys
			.retain(|(_, made)| now.saturating_sub(*made) < LASTS + RENEW);
		self.giving
			.retain(|_, (_, made)| now.saturating_sub(*made) < KEPT);
		self.taken
			.retain(|_, came| now.saturating_sub(*came) < KEPT);
		self.points.retain(|at, _| nodes.contains(at));
		for node in nodes {
			let point = self.points.entry(*node).or_default();
			let due = now.saturating_sub(point.said) >= SAY_EVERY;
			let behind = point.answered && point.held < self.seq;
			if due || (behind && now.saturating_sub(point.said) >= 1000) {
				point.said = now;
				let len = self.announce.len() as u32;
				out.push(Out::Session(*node, self.id, self.seq, self.hash, len));
			}
		}
		// Those begun are asked for.
		for paying in &mut self.paying {
			if paying.stage == Stage::Begun {
				paying.stage = Stage::Looking;
				paying.at = now;
				out.push(Out::GetAnnounce(paying.nodes[0], paying.to));
			}
		}
		let mut i = 0;
		while i < self.paying.len() {
			let paying = &self.paying[i];
			let late = now.saturating_sub(paying.at) >= WAIT;
			let waiting = !matches!(paying.stage, Stage::Passed(_));
			// (One passed on waits for its answer for as long as a
			// message is kept to be taken.)
			let given_up =
				matches!(paying.stage, Stage::Passed(_)) && now.saturating_sub(paying.at) >= KEPT;
			if !((late && waiting) || given_up) {
				i += 1;
				continue;
			}
			// (One given up is no longer there: the next is at its
			// place.)
			let (sent, failed) = self.next(i, now, "it did not come in time");
			if failed.is_empty() {
				i += 1;
			}
			out.extend(sent);
			events.extend(failed);
		}
		(out, events)
	}

	/// The node at `from` holds, for the wallet `id`, the announcement
	/// of the number `seq`.
	pub fn state(&mut self, from: SocketAddr, id: &Digest, seq: u64) -> Option<Event> {
		if *id != self.id {
			return None;
		}
		let point = self.points.get_mut(&from)?;
		point.held = seq;
		point.answered = true;
		// Of a higher number than this wallet made: another node has
		// it, which is told of once.
		if seq > self.seq && !self.twin {
			self.twin = true;
			return Some(Event::Twin(from));
		}
		None
	}

	/// Begins a payment of `slate` to the wallet `to`, which is reached
	/// at `nodes`: its announcement is asked of the first, when next it
	/// is time ([`Online::tick`]).
	pub fn pay(
		&mut self,
		to: Digest,
		slate: Slate,
		nodes: Vec<SocketAddr>,
		now: u64,
	) -> Result<(), String> {
		if nodes.is_empty() {
			return Err(String::from(
				"none of the nodes that wallets are reached at is a peer",
			));
		}
		let paying = Paying {
			to,
			slate,
			nodes,
			tried: 0,
			stage: Stage::Begun,
			at: now,
			reply: None,
		};
		self.paying.push(paying);
		Ok(())
	}

	/// Has the payment `i` go on at the next node the wallet it pays is
	/// reached at, because of `why`: what is to be sent for that. Or, if
	/// there is none, gives it up, and says so: and it is then no longer
	/// there.
	fn next(&mut self, i: usize, now: u64, why: &str) -> (Vec<Out>, Vec<Event>) {
		let paying = &mut self.paying[i];
		paying.tried += 1;
		paying.at = now;
		paying.reply = None;
		let Some(node) = paying.nodes.get(paying.tried).copied() else {
			let paying = self.paying.remove(i);
			let failed = Event::Failed(paying.slate, paying.to, String::from(why));
			return (Vec::new(), vec![failed]);
		};
		paying.stage = Stage::Looking;
		(vec![Out::GetAnnounce(node, paying.to)], Vec::new())
	}

	/// The payment that is at the node `from`, at the stage `stage`.
	fn find(&self, from: SocketAddr, stage: impl Fn(&Stage) -> bool) -> Option<usize> {
		let at = |paying: &Paying| paying.nodes.get(paying.tried) == Some(&from);
		self.paying
			.iter()
			.position(|paying| at(paying) && stage(&paying.stage))
	}

	/// The node at `from` said that the wallet `id` announced what has
	/// the hash `hash`: or, if that is nothing, that it holds nothing
	/// of it. It is asked for; or the next node is tried.
	pub fn announced_is(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		hash: &Digest,
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		let looking = |stage: &Stage| *stage == Stage::Looking;
		let found = self
			.find(from, looking)
			.filter(|i| self.paying[*i].to == *id);
		let Some(i) = found else {
			return (Vec::new(), Vec::new());
		};
		if *hash == [0; 32] {
			return self.next(i, now, "the wallet is not reached at any node");
		}
		let paying = &mut self.paying[i];
		paying.stage = Stage::Fetching(*hash);
		paying.at = now;
		(vec![Out::Fetch(from, Object::Announce, *hash)], Vec::new())
	}

	/// The announcement `bytes`, of the hash `hash`, came of `from`: the
	/// slate of the payment that it is for is sealed to it, and offered
	/// to that node.
	pub fn announcement(
		&mut self,
		from: SocketAddr,
		hash: &Digest,
		bytes: &[u8],
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> (Vec<Out>, Vec<Event>) {
		let fetching = |stage: &Stage| *stage == Stage::Fetching(*hash);
		let Some(i) = self.find(from, fetching) else {
			return (Vec::new(), Vec::new());
		};
		let to = self.paying[i].to;
		let read = Announced::read(bytes, now / 1000).filter(|read| read.id() == to);
		let sealed = read.and_then(|read| {
			let reply = mlkem::keygen(&chance64(chance)?);
			let body = self.paying[i].slate.to_bytes();
			let sealed = sealed::seal(&read, reply.public_key(), KIND_SLATE, &body, &chance()?)?;
			Some((reply, sealed))
		});
		let Some((reply, sealed)) = sealed else {
			let why = "what the node gave was not the wallet's announcement";
			return self.next(i, now, why);
		};
		let id = sealed::sealed_id(&sealed);
		let len = sealed.len() as u32;
		self.giving.insert(id, (Arc::new(sealed), now));
		let paying = &mut self.paying[i];
		paying.reply = Some(reply);
		paying.stage = Stage::Offered(id);
		paying.at = now;
		(vec![Out::Offer(from, to, id, len)], Vec::new())
	}

	/// The node at `from` says what became of the message `id`.
	pub fn noticed(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		notice: Notice,
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		let offered = |stage: &Stage| *stage == Stage::Offered(*id);
		let Some(i) = self.find(from, offered) else {
			return (Vec::new(), Vec::new());
		};
		if notice == Notice::Passed {
			let paying = &mut self.paying[i];
			paying.stage = Stage::Passed(*id);
			paying.at = now;
			let passed = Event::Passed(paying.slate, paying.to);
			return (Vec::new(), vec![passed]);
		}
		self.next(i, now, notice.name())
	}

	/// The node at `from` offers the sealed message `id`, of `len`
	/// bytes, for `whom`: asked for, if it is for this wallet, or is an
	/// answer to a message that this wallet sent, and has not come.
	pub fn offered(
		&mut self,
		from: SocketAddr,
		whom: &Digest,
		id: &Digest,
		len: u32,
	) -> Option<Out> {
		if self.taken.contains_key(id) || len as usize > sealed::MAX_SEALED {
			return None;
		}
		let answers = |paying: &Paying| match paying.stage {
			Stage::Offered(sent) | Stage::Passed(sent) => sent == *whom,
			_ => false,
		};
		let ours = *whom == self.id || self.paying.iter().any(answers);
		ours.then_some(Out::Fetch(from, Object::Sealed, *id))
	}

	/// The sealed message `bytes`, of the id `id`, came of `from`: a
	/// slate for this wallet, to be answered, or the answer to one that
	/// it sent. The node is told that it was taken.
	pub fn sealed(
		&mut self,
		from: SocketAddr,
		id: &Digest,
		bytes: &[u8],
		now: u64,
	) -> (Vec<Out>, Vec<Event>) {
		if self.taken.contains_key(id) {
			return (Vec::new(), Vec::new());
		}
		let taken = vec![Out::Notice(from, *id, Notice::Taken)];
		// A slate for this wallet: opened by whichever key it was sealed
		// to.
		if sealed::sealed_to(bytes) == Some(self.id) {
			let opened = self
				.keys
				.iter()
				.find_map(|(key, _)| sealed::open(key, &self.id, bytes));
			let Some(opened) = opened.filter(|opened| opened.kind == KIND_SLATE) else {
				return (Vec::new(), Vec::new());
			};
			let slate = Slate::from_bytes(&opened.body).filter(|slate| slate.to.is_none());
			let Some(slate) = slate else {
				return (Vec::new(), Vec::new());
			};
			self.taken.insert(*id, now);
			let asked = Asked {
				slate,
				reply: opened.reply,
				id: opened.id,
				by: from,
			};
			return (taken, vec![Event::Asked(asked)]);
		}
		// The answer to a slate that this wallet sent: of the wallet it
		// was sent to, and to that slate, answered.
		let Some(answers) = sealed::sealed_answers(bytes) else {
			return (Vec::new(), Vec::new());
		};
		let sent = |paying: &Paying| match paying.stage {
			Stage::Offered(sent) | Stage::Passed(sent) => sent == answers,
			_ => false,
		};
		let Some(i) = self.paying.iter().position(sent) else {
			return (Vec::new(), Vec::new());
		};
		let paying = &self.paying[i];
		let Some(reply) = &paying.reply else {
			return (Vec::new(), Vec::new());
		};
		let opened = sealed::open_answer(reply, &answers, bytes);
		let opened =
			opened.filter(|opened| opened.from == Some(paying.to) && opened.kind == KIND_SLATE);
		let answer = opened.and_then(|opened| Slate::from_bytes(&opened.body));
		let begun = paying.slate;
		let same = |slate: &Slate| {
			let of = (slate.id, slate.amount, slate.fee);
			of == (begun.id, begun.amount, begun.fee) && slate.to.is_some()
		};
		let Some(answer) = answer.filter(same) else {
			return (Vec::new(), Vec::new());
		};
		self.taken.insert(*id, now);
		let paying = self.paying.remove(i);
		(taken, vec![Event::Answered(answer, paying.to)])
	}

	/// Gives back `answer`, the answer to the slate that came as
	/// `asked`: sealed to the key it carried, signed, and offered to
	/// the node it came by, to pass back.
	pub fn answer(
		&mut self,
		asked: &Asked,
		answer: &Slate,
		now: u64,
		chance: &mut impl FnMut() -> Option<[u8; 32]>,
	) -> Option<Out> {
		let body = answer.to_bytes();
		let sealed = sealed::seal_answer(
			&self.identity,
			&asked.reply,
			&asked.id,
			KIND_SLATE,
			&body,
			&chance()?,
		)?;
		let id = sealed::sealed_id(&sealed);
		let len = sealed.len() as u32;
		self.giving.insert(id, (Arc::new(sealed), now));
		Some(Out::Offer(asked.by, asked.id, id, len))
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::mldsa;
	use crate::online::{Event, KEPT, Online, Out, RENEW, SAY_EVERY, WAIT};
	use crate::relay::{Act, Notice, Relay};
	use crate::sealed;
	use crate::slate::Slate;
	use crate::sync::Object;
	use std::net::SocketAddr;

	fn addr(host: u8) -> SocketAddr {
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

	fn online(seed: u8, now: u64) -> Online {
		Online::new(mldsa::keygen(&[seed; 32]), now, &mut chance()).unwrap()
	}

	fn slate(amount: u64) -> Slate {
		Slate {
			id: [amount as u8; 16],
			amount,
			fee: 1,
			to: None,
			memo: [0; crate::payment::MEMO],
		}
	}

	#[test]
	fn online_sessions() {
		// The wallet says it is there to each node, every so often, and
		// at once to one that holds less than its last: and makes a new
		// key now and then, announced by a higher number.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let nodes = [addr(1), addr(2)];
		let (out, _) = alice.tick(&nodes, now, &mut chance());
		let hash = sealed::announce_hash(&alice.object(&alice.hash).unwrap());
		let len = sealed::ANNOUNCE_LEN as u32;
		let id = alice.id();
		assert_eq!(out.len(), 2);
		assert!(out.contains(&Out::Session(addr(1), id, now, hash, len)));
		assert!(out.contains(&Out::Session(addr(2), id, now, hash, len)));
		assert!(
			alice
				.tick(&nodes, now + SAY_EVERY - 1, &mut chance())
				.0
				.is_empty()
		);
		assert_eq!(alice.state(addr(1), &alice.id(), now), None);
		assert_eq!(alice.points()[&addr(1)].held, now);
		assert_eq!(
			alice.tick(&nodes, now + SAY_EVERY, &mut chance()).0.len(),
			2
		);
		// A node that holds an older one is told again soon.
		assert_eq!(alice.state(addr(2), &alice.id(), now - 1), None);
		let (out, _) = alice.tick(&nodes, now + SAY_EVERY + 1000, &mut chance());
		assert_eq!(out.len(), 1);
		// Renewed, of a higher number.
		let later = now + RENEW;
		alice.tick(&nodes, later, &mut chance());
		assert_eq!(alice.seq(), later);
		assert!(alice.object(&hash).is_none());
		// A node that holds one of a higher number than this wallet
		// made: another copy of it is running, told of once.
		assert_eq!(
			alice.state(addr(1), &alice.id(), later + 5),
			Some(Event::Twin(addr(1)))
		);
		assert_eq!(alice.state(addr(1), &alice.id(), later + 6), None);
		// A node it is no longer reached at is let go.
		alice.tick(&nodes[..1], later + 1, &mut chance());
		assert_eq!(alice.points().len(), 1);
	}

	/// Carries what `out` says to the relay `relay`, at `at`, of
	/// `wallets`, until nothing more is said: the events of each
	/// wallet.
	fn carry(
		relay: &mut Relay,
		at: SocketAddr,
		wallets: &mut [(&mut Online, SocketAddr)],
		out: Vec<(SocketAddr, Out)>,
		now: u64,
	) -> Vec<(usize, Event)> {
		let mut events = Vec::new();
		let mut queue: Vec<(SocketAddr, Out)> = out;
		while let Some((from, out)) = queue.pop() {
			let who = |addr: SocketAddr, wallets: &[(&mut Online, SocketAddr)]| {
				wallets.iter().position(|w| w.1 == addr)
			};
			match out {
				Out::Session(to, id, seq, hash, _) => {
					assert_eq!(to, at);
					let (held, act) = relay.said(from, (id, seq, hash), now);
					let w = who(from, wallets).unwrap();
					if let Some(event) = wallets[w].0.state(at, &id, held) {
						events.push((w, event));
					}
					if let Some(Act::Fetch(of, _, hash)) = act {
						let bytes = wallets[who(of, wallets).unwrap()].0.object(&hash).unwrap();
						assert!(relay.announced(of, &hash, bytes.to_vec(), now));
					}
				}
				Out::GetAnnounce(_, id) => {
					let w = who(from, wallets).unwrap();
					let hash = relay.announcement(&id).map_or([0; 32], |held| held.0);
					let (out, evs) = wallets[w].0.announced_is(at, &id, &hash, now);
					queue.extend(out.into_iter().map(|out| (from, out)));
					events.extend(evs.into_iter().map(|event| (w, event)));
				}
				Out::Fetch(_, Object::Announce, hash) => {
					let w = who(from, wallets).unwrap();
					let bytes = relay.object(&hash).unwrap();
					let (out, evs) =
						wallets[w]
							.0
							.announcement(at, &hash, &bytes, now, &mut chance());
					queue.extend(out.into_iter().map(|out| (from, out)));
					events.extend(evs.into_iter().map(|event| (w, event)));
				}
				Out::Offer(_, whom, id, len) => {
					let mut acts = vec![relay.offered(from, (whom, id, len), now)];
					while let Some(act) = acts.pop() {
						match act {
							Act::Fetch(of, _, id) => {
								let bytes =
									wallets[who(of, wallets).unwrap()].0.object(&id).unwrap();
								acts.extend(relay.came(of, &id, bytes.to_vec(), now));
							}
							Act::Offer(to, whom, id, len) => {
								let w = who(to, wallets).unwrap();
								if let Some(Out::Fetch(_, Object::Sealed, id)) =
									wallets[w].0.offered(at, &whom, &id, len)
								{
									let bytes = relay.object(&id).unwrap();
									let (out, evs) = wallets[w].0.sealed(at, &id, &bytes, now);
									queue.extend(out.into_iter().map(|out| (to, out)));
									events.extend(evs.into_iter().map(|event| (w, event)));
								}
							}
							Act::Notice(to, id, notice) => {
								let w = who(to, wallets).unwrap();
								let (out, evs) = wallets[w].0.noticed(at, &id, notice, now);
								queue.extend(out.into_iter().map(|out| (to, out)));
								events.extend(evs.into_iter().map(|event| (w, event)));
							}
							// (No ways here: every wallet is at an
							// address.)
							Act::Say(..) | Act::Publish(..) => unreachable!("no ways here"),
						}
					}
				}
				Out::Notice(_, id, notice) => {
					acts_of(
						relay,
						wallets,
						at,
						from,
						&id,
						notice,
						now,
						&mut queue,
						&mut events,
					);
				}
				Out::Fetch(..) => panic!("not asked of a relay here"),
			}
		}
		events
	}

	#[allow(clippy::too_many_arguments)]
	fn acts_of(
		relay: &mut Relay,
		wallets: &mut [(&mut Online, SocketAddr)],
		at: SocketAddr,
		from: SocketAddr,
		id: &Digest,
		notice: Notice,
		now: u64,
		queue: &mut Vec<(SocketAddr, Out)>,
		events: &mut Vec<(usize, Event)>,
	) {
		if let Some(Act::Notice(to, id, notice)) = relay.noticed(from, id, notice) {
			let w = wallets.iter().position(|w| w.1 == to).unwrap();
			let (out, evs) = wallets[w].0.noticed(at, &id, notice, now);
			queue.extend(out.into_iter().map(|out| (to, out)));
			events.extend(evs.into_iter().map(|event| (w, event)));
		}
	}

	#[test]
	fn online_paid() {
		// Alice pays Bob, who is reached at a relay: the slate goes to
		// Bob, who answers, and the answer comes back to Alice, of Bob.
		let now = 1_000_000;
		let (mut alice, mut bob) = (online(1, now), online(2, now));
		let (relay_at, alice_at, bob_at) = (addr(9), addr(1), addr(2));
		let mut relay = Relay::new(10);
		let (out, _) = bob.tick(&[relay_at], now, &mut chance());
		let out: Vec<_> = out.into_iter().map(|out| (bob_at, out)).collect();
		let mut wallets = [(&mut alice, alice_at), (&mut bob, bob_at)];
		carry(&mut relay, relay_at, &mut wallets, out, now);
		assert_eq!(relay.sessions(), 1);
		let bob_id = wallets[1].0.id();
		let paid = wallets[0].0.pay(bob_id, slate(50), vec![relay_at], now);
		assert_eq!(paid, Ok(()));
		// (Asked for when it is next time.)
		let (first, _) = wallets[0].0.tick(&[], now, &mut chance());
		assert_eq!(first, [Out::GetAnnounce(relay_at, bob_id)]);
		let first = first.into_iter().map(|out| (alice_at, out)).collect();
		let events = carry(&mut relay, relay_at, &mut wallets, first, now);
		// Bob is asked, and Alice told that it was passed on.
		let asked = events.iter().find_map(|(w, event)| match event {
			Event::Asked(asked) if *w == 1 => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("Bob is asked");
		assert_eq!(asked.slate, slate(50));
		assert!(events.contains(&(0, Event::Passed(slate(50), bob_id))));
		// Bob answers: Alice has the answer, of Bob.
		let answered = Slate {
			to: Some([7; 32]),
			..slate(50)
		};
		let out = wallets[1]
			.0
			.answer(&asked, &answered, now, &mut chance())
			.unwrap();
		let events = carry(&mut relay, relay_at, &mut wallets, vec![(bob_at, out)], now);
		assert!(
			events.contains(&(0, Event::Answered(answered, bob_id))),
			"{:?}",
			events
		);
		assert_eq!(wallets[0].0.paying(), 0);
		// The same message again is nothing.
		let out = wallets[1]
			.0
			.answer(&asked, &answered, now, &mut chance())
			.unwrap();
		let events = carry(&mut relay, relay_at, &mut wallets, vec![(bob_at, out)], now);
		assert!(!events.iter().any(|(w, _)| *w == 0));
	}

	#[test]
	fn online_unreached() {
		// A wallet that is reached at none of the nodes: each is tried,
		// and the payment given up.
		let now = 1_000_000;
		let mut alice = online(1, now);
		let (one, two) = (addr(8), addr(9));
		let nobody = [5; 32];
		assert_eq!(alice.pay(nobody, slate(5), vec![one, two], now), Ok(()));
		let (out, _) = alice.tick(&[], now, &mut chance());
		assert_eq!(out, [Out::GetAnnounce(one, nobody)]);
		// Of another node than was asked, nothing.
		assert_eq!(
			alice.announced_is(two, &nobody, &[0; 32], now),
			(Vec::new(), Vec::new())
		);
		assert_eq!(
			alice.announced_is(one, &nobody, &[0; 32], now),
			(vec![Out::GetAnnounce(two, nobody)], Vec::new())
		);
		let (out, events) = alice.announced_is(two, &nobody, &[0; 32], now);
		assert!(out.is_empty());
		assert!(
			matches!(&events[..], [Event::Failed(failed, to, _)] if *failed == slate(5) && *to == nobody)
		);
		assert_eq!(alice.paying(), 0);
		// And one whose step does not come in time, likewise.
		alice.pay(nobody, slate(6), vec![one], now).unwrap();
		alice.tick(&[], now, &mut chance());
		assert!(alice.tick(&[], now + WAIT - 1, &mut chance()).1.is_empty());
		let (_, events) = alice.tick(&[], now + WAIT, &mut chance());
		assert!(matches!(&events[..], [Event::Failed(..)]));
		// And with no node at all, it is not begun.
		assert!(alice.pay(nobody, slate(7), Vec::new(), now).is_err());
		// One passed on waits for its answer longer, and is then given
		// up.
		let (relay_at, mut bob) = (addr(9), online(2, now));
		let bob_id = bob.id();
		alice.pay(bob_id, slate(8), vec![relay_at], now).unwrap();
		alice.tick(&[], now, &mut chance());
		let bobs = bob.object(&bob.hash).unwrap();
		let hash = sealed::announce_hash(&bobs);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, _) = alice.announcement(relay_at, &hash, &bobs, now, &mut chance());
		let [Out::Offer(_, _, id, _)] = out[..] else {
			panic!("{:?}", out)
		};
		alice.noticed(relay_at, &id, Notice::Passed, now);
		assert!(alice.tick(&[], now + WAIT, &mut chance()).1.is_empty());
		let (_, events) = alice.tick(&[], now + KEPT, &mut chance());
		assert!(matches!(&events[..], [Event::Failed(..)]));
		let _ = bob.tick(&[], now, &mut chance());
	}

	#[test]
	fn online_forged() {
		// An answer that is not of the wallet paid, or not of the slate
		// sent, is nothing: and an announcement that is not of the
		// wallet paid has the next node tried.
		let now = 1_000_000;
		let (mut alice, mut bob, mut carol) = (online(1, now), online(2, now), online(3, now));
		let relay_at = addr(9);
		let bob_id = bob.id();
		alice.pay(bob_id, slate(5), vec![relay_at], now).unwrap();
		alice.tick(&[], now, &mut chance());
		let carols = carol.object(&carol.hash).unwrap();
		let hash = sealed::announce_hash(&carols);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, events) = alice.announcement(relay_at, &hash, &carols, now, &mut chance());
		assert!(out.is_empty());
		assert!(matches!(&events[..], [Event::Failed(..)]));
		// Sealed to Bob: Carol answers in his place, and is not taken.
		alice.pay(bob_id, slate(5), vec![relay_at], now).unwrap();
		alice.tick(&[], now, &mut chance());
		let bobs = bob.object(&bob.hash).unwrap();
		let hash = sealed::announce_hash(&bobs);
		alice.announced_is(relay_at, &bob_id, &hash, now);
		let (out, _) = alice.announcement(relay_at, &hash, &bobs, now, &mut chance());
		let [Out::Offer(_, _, id, _)] = out[..] else {
			panic!("{:?}", out)
		};
		let sent = alice.object(&id).unwrap();
		let (_, events) = bob.sealed(relay_at, &id, &sent, now);
		let [Event::Asked(asked)] = &events[..] else {
			panic!("{:?}", events)
		};
		let answered = Slate {
			to: Some([7; 32]),
			..slate(5)
		};
		let Some(Out::Offer(_, _, forged, _)) = carol.answer(asked, &answered, now, &mut chance())
		else {
			panic!()
		};
		let forged_bytes = carol.object(&forged).unwrap();
		assert_eq!(
			alice.sealed(relay_at, &forged, &forged_bytes, now),
			(Vec::new(), Vec::new())
		);
		// Bob's answer to another slate than was sent: not taken.
		let other = Slate {
			to: Some([7; 32]),
			..slate(6)
		};
		let Some(Out::Offer(_, _, wrong, _)) = bob.answer(asked, &other, now, &mut chance()) else {
			panic!()
		};
		let wrong_bytes = bob.object(&wrong).unwrap();
		assert_eq!(
			alice.sealed(relay_at, &wrong, &wrong_bytes, now),
			(Vec::new(), Vec::new())
		);
		// And Bob's answer to it is.
		let Some(Out::Offer(_, _, right, _)) = bob.answer(asked, &answered, now, &mut chance())
		else {
			panic!()
		};
		let right_bytes = bob.object(&right).unwrap();
		let (out, events) = alice.sealed(relay_at, &right, &right_bytes, now);
		assert_eq!(out, [Out::Notice(relay_at, right, Notice::Taken)]);
		assert_eq!(events, [Event::Answered(answered, bob_id)]);
	}
}
