//! What a node does in onion mode: it carries the steps of ways between
//! its neighbours, keeps the ways that its wallet is reached by and sends
//! by, and, if it relays, answers what is said to it at the end of a way.
//!
//! # Carrying
//!
//! A step ([`crate::way::Step`]) that is short goes to the neighbour in
//! a datagram of its own (STEP). One that is longer, and no more than a
//! few datagrams ([`PUSHED`]), goes at once in as many, each a part of it
//! ([`PART`]): the neighbour puts them together, and nothing is asked
//! for. Should a part be lost, the step is told of a little later
//! (CARRY), once, and the neighbour asks for it by its hash, as it asks
//! for anything that is more than a datagram. A step longer than that is
//! told of and asked for, and told of again now and then until it is
//! asked for ([`TELL_AGAIN`], [`KEPT`]).
//!
//! What is kept for neighbours, and of them, is bounded in all and for
//! each: the steps told of to one neighbour, and along one way; the
//! steps that one neighbour told of; and the steps of one neighbour
//! that are being put together. So a neighbour that sends what comes to
//! nothing has a share of the room, and not all of it.
//!
//! What is told of to a neighbour goes along a way, and each way through
//! this node is of whoever opened it, who names the neighbour that it
//! goes on to. So that whoever opens many ways, to one neighbour or to
//! many of its own naming, does not take the room of all the others, a
//! step that there is no room for is kept all the same if its way would
//! hold less than the way that holds the most, of that neighbour's or of
//! all: the oldest step of that way is let go for it ([`Routed::carry`]).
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
use crate::onion::{Handshakes, Made, Work};
use crate::online::{self, Event, Online};
use crate::relay::{Act, Notice, Relay, Values};
use crate::sealed;
use crate::shares::Shares;
use crate::subname;
use crate::sync::Object;
use crate::way::{self, Came, Certs, Limits, Purpose, Relayed, Step, Way};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

/// How long what came along a way whole is kept for the wallet to be
/// given, and the ids of what came down its way, in milliseconds: and
/// how many bytes of the one, and how many of the other, are kept at the
/// most ([`Routed::stashed`]).
pub const STASH_FOR: u64 = 120_000;
pub const STASH_MOST: usize = 8 << 20;
pub const TAKEN_MOST: usize = 4096;
/// How many times in a minute the wallet says along its way that it
/// would not take what came down it, at the most ([`way::TAKEN`]). It
/// says so of what it cannot open, which anyone that knows its id may
/// give its relay as often as they like: and what it says goes up the
/// same way, of the same allowance, as its saying that it is there. Past
/// this it says nothing of such a one, and the relay makes room of what
/// it keeps for the wallet all the same ([`crate::relay`]).
pub const REFUSED_A_MINUTE: usize = 30;
use std::net::SocketAddr;
use std::sync::Arc;

/// How often a neighbour that has not asked for what it was told of is
/// told again, and how long what is told of is kept for it: in
/// milliseconds.
pub const TELL_AGAIN: u64 = 400;
pub const KEPT: u64 = 30_000;

/// What marks the kind of a step that is a part of a longer one: before
/// its bytes are which part it is, of how many, and the first bytes of
/// the hash of the whole.
pub const PART: u8 = 0x80;
const PART_HEAD: usize = 2 + CHECK;
const CHECK: usize = 8;
/// How many bytes of a step a part carries, how many parts a step goes
/// in at the most, and so the longest step that goes at once: which
/// holds what is said of the length of a slate, sealed, and all that is
/// shorter.
const PART_LEN: usize = way::STEPPED - PART_HEAD;
const PARTS: usize = 16;
pub const PUSHED: usize = PARTS * PART_LEN;
const _: () = assert!(PUSHED >= way::SIZES[2] + crate::onion::SEAL);
/// How many steps are being put together of their parts at the most,
/// for how long each (in milliseconds); and how many steps that came
/// whole are remembered, so that none comes twice.
const GATHERING: usize = 256;
const GATHERED: u64 = 5_000;
const HAD: usize = 1024;
/// How many steps of one neighbour are being put together at the most:
/// a share of the whole, so that a neighbour that sends first parts and
/// no more does not keep the steps of the others from being put
/// together.
const GATHERING_EACH: usize = GATHERING / 8;

/// How long a way that the wallet sends by is kept with nothing coming
/// back along it; and how long one that it is reached by, with nothing
/// coming back though it says it is there every so often.
const SEND_IDLE: u64 = 120_000;
const SESSION_IDLE: u64 = 3 * online::SAY_EVERY;

/// How many spare ways a wallet keeps open, through two relays each, to
/// go on from when it pays: and how often a spare says that it is there
/// yet, so that its relays keep it.
const SPARES: usize = 2;
const SPARE_SAYS: u64 = online::SAY_EVERY;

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
/// How many things are told of to one neighbour and kept for it, and
/// how many bytes of them, at the most; and how many things one
/// neighbour told of are being asked for: a share of the whole each, so
/// that what goes to one neighbour, or comes of one, does not take the
/// room of what goes to the others.
const LEAVING_EACH: usize = LEAVING / 8;
const LEAVING_BYTES_EACH: usize = LEAVING_BYTES / 8;
const COMING_EACH: usize = COMING / 16;
/// How many things are told of and kept along one way at the most: more
/// than a wallet says at once along the way that it is reached by, of
/// itself and of its names ([`crate::relay::EACH_WAY`]). Whoever opens
/// a way through this node fills what is kept for that way, and not for
/// the others.
const LEAVING_WAY: usize = 32;
/// How long a step that went at once is kept after it is told of, with
/// the neighbour not asking for it (in milliseconds): the neighbour has
/// it, or was not told, and it is told of no more. One that is asked
/// for is asked for at once, and again within a few seconds if what was
/// asked is lost: this is longer than that, twice over.
const PUSHED_KEPT: u64 = 10_000;

/// What a step told of and kept weighs, by its length: as many bytes as
/// it is, and no fewer than its share of the room in number (sixteen
/// thousand), so that what a way holds is one measure of both.
fn weight(len: usize) -> usize {
	len.max(LEAVING_BYTES / LEAVING)
}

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
	/// Whether it went at once, in parts: it is told of once, should a
	/// part have been lost, and no more.
	pushed: bool,
	/// Whether the neighbour has asked for it: so that it is kept while
	/// it may be asked for again.
	wanted: bool,
}

/// A step that is being put together of its parts.
struct Gathering {
	parts: Vec<Option<Vec<u8>>>,
	at: u64,
}

/// What a step that comes in parts is known by: who sent it, the way,
/// its kind and count, and the first bytes of its hash.
type Parted = (SocketAddr, u64, u8, u64, [u8; CHECK]);

/// Something that a neighbour told of, being asked for.
#[derive(Clone, Copy)]
struct Coming {
	from: SocketAddr,
	circuit: u64,
	kind: u8,
	count: u64,
	at: u64,
}

/// What a node needs, to do what comes along a way: its handshake keys
/// as a relay, if it relays; whether a node is a relay of the list; and
/// random bytes.
pub struct Ctx<'a> {
	pub handshakes: Option<&'a Handshakes>,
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
	/// Whether spare ways are kept: a wallet is online, that may pay.
	pub spares: bool,
}

/// What a node keeps of ways.
pub struct Routed {
	relayed: Relayed,
	ways: Vec<Way>,
	/// The handshake keys of the relays that its ways went through.
	certs: Certs,
	leaving: HashMap<Digest, Leaving>,
	/// The bytes of what is told of and kept ([`LEAVING_BYTES`]); how
	/// many things, and bytes, are kept for each neighbour
	/// ([`LEAVING_EACH`], [`LEAVING_BYTES_EACH`]); and how many along each
	/// way, known by the neighbour and its number ([`LEAVING_WAY`]).
	leaving_bytes: usize,
	leaving_of: HashMap<SocketAddr, (usize, usize)>,
	leaving_way: HashMap<(SocketAddr, u64), usize>,
	/// Of each way that something is kept along, known as above: what it
	/// holds, weighed ([`weight`]), and the hashes of what it holds, the
	/// oldest first. And the same ways by what they hold, the most last:
	/// of all, and of each neighbour. So that the way that holds the most
	/// is found at once, when there is no room for another's
	/// ([`Routed::carry`]).
	held: HashMap<(SocketAddr, u64), (usize, VecDeque<Digest>)>,
	heaviest: BTreeSet<(usize, SocketAddr, u64)>,
	heaviest_of: BTreeSet<(SocketAddr, usize, u64)>,
	coming: HashMap<Digest, Coming>,
	/// Those of the neighbours of each host, whatever their ports, the
	/// oldest first ([`COMING_EACH`]); and of each host, those of each way,
	/// known by the neighbour and its number: so that one way does not take
	/// the room of a host's others, nor one host the room of all, and none
	/// keeps its place by telling first ([`crate::shares`]).
	coming_of: Shares<SocketAddr, Digest, u64>,
	coming_ways: HashMap<SocketAddr, Shares<(SocketAddr, u64), Digest, u64>>,
	/// The steps that are being put together of their parts, and those of
	/// each host, the oldest first ([`GATHERING_EACH`]); and the hashes of
	/// those that came whole of late, the oldest first, and the same to be
	/// looked in.
	gathering: HashMap<Parted, Gathering>,
	gathering_of: Shares<SocketAddr, Parted, u64>,
	had: std::collections::VecDeque<(SocketAddr, Digest)>,
	had_in: HashSet<(SocketAddr, Digest)>,
	/// What is to be said along a way that is not open yet: for what, to
	/// which node, and since when.
	waiting: Vec<(Purpose, Listed, Vec<u8>, u64)>,
	/// The relays that did not answer of late, until when.
	suspect: HashMap<SocketAddr, u64>,
	/// What the wallet is to be given as if it asked for it: what came
	/// along a way whole, by its hash or id; and the ids of the messages
	/// that came down its way, that it is to say came.
	///
	/// Each with when it came, and in that order beside: so that what
	/// the wallet never took, as what was not for it, is let go after a
	/// while, and what is kept is never more than so much ([`STASH_MOST`],
	/// [`TAKEN_MOST`]). A relay, or a wallet that is paid, may send
	/// along a way as much as the way bears, for as long as it is open.
	stash: HashMap<Digest, (Vec<u8>, u64)>,
	stashed: std::collections::VecDeque<(u64, Digest)>,
	stash_bytes: usize,
	taken: HashMap<Digest, u64>,
	took: std::collections::VecDeque<(u64, Digest)>,
	/// When the wallet last said that it would not take what came, of
	/// late ([`REFUSED_A_MINUTE`]).
	refused: std::collections::VecDeque<u64>,
	/// What the numbers of ways, and of stretches of them, are made of:
	/// a number at random, and how many have been made.
	next: u64,
	made: u64,
	/// Random bytes kept, to go on from a spare with as soon as the
	/// wallet pays, and not when the ways are next looked to.
	chance: Option<[u8; 96]>,
	/// A secret of this node's, at random, that what it gives along a way
	/// is claimed by ([`Routed::claim`]): once it has given anything.
	claim_key: Option<[u8; 32]>,
	/// The steps that came, of which something of the agreeing of keys
	/// is to be made beside first ([`crate::onion::Bench`]): each to be
	/// made by whoever has let go of the ways, and to come again
	/// ([`Routed::step`]). Put by so only where keys are agreed beside
	/// ([`Routed::beside`]).
	again: Vec<Again>,
	/// Whether a way waited, when the ways were last looked to, for a
	/// relay that may be first on it to be a peer ([`Routed::begin`]): how
	/// many listed relays would do, were they peers. And whether that was
	/// told ([`Routed::unpeered`]).
	unpeered: Option<usize>,
	told_unpeered: bool,
}

/// A step that is to come again once a signature is checked: who it
/// came from, the step, its bytes, and what is to be checked.
pub type Again = (SocketAddr, (u64, u8, u64), Vec<u8>, Work);

/// What a way that the wallet sends by is for, by what is first said
/// along it: the wallet that is asked after or given something; or, of
/// a transaction given to be told of, the transaction. A way is for one
/// of these, so that the node at its end does not learn from the way
/// that two wallets are paid by one, or which transaction pays whom.
fn tag_of(purpose: Purpose, said: &[u8]) -> Digest {
	let Some((code, rest)) = said.split_first().filter(|_| purpose == Purpose::Send) else {
		return [0; 32];
	};
	let whom = match *code {
		way::ASK => rest.try_into().ok(),
		way::GIVE => rest.get(32..).and_then(sealed::sealed_to),
		_ => None,
	};
	whom.unwrap_or_else(|| blake3::hash(said))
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
	/// The same, holding the ways of others through this node to
	/// `limits`: what a node sets ([`crate::config`]).
	pub fn with_limits(mut self, limits: Limits) -> Self {
		self.relayed = Relayed::new(limits);
		self
	}

	/// With ways numbered from `start`, which is to be at random.
	pub fn new(start: u64) -> Self {
		Self {
			relayed: Relayed::new(Limits::default()),
			ways: Vec::new(),
			certs: Certs::new(),
			leaving: HashMap::new(),
			leaving_bytes: 0,
			leaving_of: HashMap::new(),
			leaving_way: HashMap::new(),
			held: HashMap::new(),
			heaviest: BTreeSet::new(),
			heaviest_of: BTreeSet::new(),
			coming: HashMap::new(),
			coming_of: Shares::new(),
			coming_ways: HashMap::new(),
			gathering: HashMap::new(),
			gathering_of: Shares::new(),
			had: std::collections::VecDeque::new(),
			had_in: HashSet::new(),
			waiting: Vec::new(),
			suspect: HashMap::new(),
			stash: HashMap::new(),
			stashed: std::collections::VecDeque::new(),
			stash_bytes: 0,
			taken: HashMap::new(),
			took: std::collections::VecDeque::new(),
			refused: std::collections::VecDeque::new(),
			next: start,
			made: 0,
			chance: None,
			claim_key: None,
			again: Vec::new(),
			unpeered: None,
			told_unpeered: false,
		}
	}

	/// The relays of each way of this node's that is for `purpose`, by
	/// where they are.
	#[cfg(test)]
	fn paths(&self, purpose: Purpose) -> Vec<Vec<SocketAddr>> {
		let of = |way: &&Way| way.purpose == purpose;
		let path = |way: &Way| way.relays().iter().map(|relay| relay.1).collect();
		self.ways.iter().filter(of).map(path).collect()
	}

	/// Keys are agreed beside from now on, for this node's ways and for
	/// those through it: by whoever takes what is put by
	/// ([`Routed::take_again`]), with the ways let go of.
	pub fn beside(&mut self) {
		self.certs.bench.beside();
	}

	/// The steps that were put by, something being to be made beside
	/// first for each: to be made ([`Work::made`]), given
	/// ([`Routed::made`]), and the steps given again.
	pub fn take_again(&mut self) -> Vec<Again> {
		std::mem::take(&mut self.again)
	}

	/// What was made beside, at `now`: for the steps that come again to
	/// find.
	pub fn made(&mut self, made: Vec<([u8; 32], Made)>, now: u64) {
		self.certs.bench.made(made, now);
	}

	/// How many keys are to be made, for the ways that this node opens
	/// to have one ready each; and those keys, made.
	pub fn keys_wanted(&self) -> usize {
		self.certs.bench.keys_wanted()
	}

	pub fn stock(&mut self, keys: Vec<crate::mlkem::SecretKey>) {
		self.certs.bench.stock(keys);
	}

	/// What is to be made beside for the step that came from `from`,
	/// if anything: the step is put by with it, to come again.
	fn put_by(&mut self, from: SocketAddr, step: (u64, u8, u64), bytes: &[u8]) {
		for work in self.certs.bench.take_wanted() {
			self.again.push((from, step, bytes.to_vec(), work));
		}
	}

	/// How many ways pass through this node, and how many it opened.
	pub fn counts(&self) -> (usize, usize) {
		(self.relayed.len(), self.ways.len())
	}

	/// How many ways through this node were let go to make room for
	/// another, since it began.
	pub fn evicted(&self) -> u64 {
		self.relayed.evicted()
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

	/// A number to know a way by, or a stretch of one: of the number
	/// that this node's began from, which is its secret, and of how many
	/// it has made, so that whoever is given two of them learns nothing of
	/// how many ways were opened between.
	fn number(&mut self) -> u64 {
		self.made = self.made.wrapping_add(1);
		let of = [self.next.to_le_bytes(), self.made.to_le_bytes()].concat();
		u64::from_le_bytes(blake3::hash(&of)[..8].try_into().expect("eight bytes"))
	}

	/// How `step` goes to its neighbour, at `now`: whole, if it is short;
	/// in parts, at once, if it is of a few datagrams, and kept to be told
	/// of once should a part be lost; or told of, and kept to be asked
	/// for. Nothing, if there is no room to keep it: along that way; or,
	/// in all or for that neighbour, with no way holding more than its
	/// way would.
	///
	/// Where there is no room in all, or for that neighbour, the way that
	/// holds the most (of all, or of that neighbour's) lets go of its
	/// oldest step, while it holds more than the step's way would with
	/// it. So whoever fills what is kept, along however many ways and to
	/// however many neighbours of its naming, loses its own steps first;
	/// and a way that holds little is carried as before. (A way through
	/// this node, going out or coming back, is known by the neighbour
	/// that it goes to and its number there, and is of one way that came
	/// in: so that it is what came in that is held to its share, from
	/// whichever end.)
	pub fn carry(&mut self, step: Step, now: u64) -> Vec<Sent> {
		if step.bytes.len() <= way::STEPPED {
			return vec![Sent::Whole(step)];
		}
		let (to, along, len) = (step.to, (step.to, step.circuit), step.bytes.len());
		if self.leaving_way.get(&along).copied().unwrap_or(0) >= LEAVING_WAY {
			return Vec::new();
		}
		let would = self.held.get(&along).map_or(0, |held| held.0) + weight(len);
		loop {
			let (of, bytes_of) = self.leaving_of.get(&to).copied().unwrap_or((0, 0));
			let mine = of >= LEAVING_EACH || bytes_of + len > LEAVING_BYTES_EACH;
			let all = self.leaving.len() >= LEAVING || self.leaving_bytes + len > LEAVING_BYTES;
			if !mine && !all {
				break;
			}
			// The way that holds the most: of the neighbour's, if it is
			// its share that is full, and else of all.
			let most = match mine {
				true => (self.heaviest_of)
					.range((to, 0, 0)..=(to, usize::MAX, u64::MAX))
					.next_back()
					.map(|most| (most.1, (most.0, most.2))),
				false => (self.heaviest.last()).map(|most| (most.0, (most.1, most.2))),
			};
			// (A way that holds as much as this one would then: by turns, so
			// that ways of one short step each, however many, do not shut a
			// neighbour; this one's own is not let go for it.)
			let oldest = most
				.filter(|most| most.0 >= would && most.1 != along)
				.and_then(|most| self.held.get(&most.1)?.1.front().copied());
			let Some(oldest) = oldest else {
				return Vec::new();
			};
			self.unkeep(&oldest);
		}
		let hash = blake3::hash(&step.bytes);
		let pushed = step.bytes.len() <= PUSHED;
		let sent = match pushed {
			true => {
				let parts = step.bytes.chunks(PART_LEN);
				let total = parts.len() as u8;
				let part = |(index, part): (usize, &[u8])| {
					let head = [index as u8, total];
					Sent::Whole(Step {
						kind: step.kind | PART,
						bytes: [&head[..], &hash[..CHECK], part].concat(),
						..step
					})
				};
				parts.enumerate().map(part).collect()
			}
			false => vec![Sent::Told {
				to: step.to,
				circuit: step.circuit,
				kind: step.kind,
				count: step.count,
				hash,
				length: step.bytes.len() as u32,
			}],
		};
		let bytes = Arc::new(step.bytes.clone());
		let leaving = Leaving {
			step,
			bytes,
			told: now,
			asked: false,
			since: now,
			pushed,
			wanted: false,
		};
		// (The same step again, which is kept once: kept anew.)
		self.unkeep(&hash);
		self.leaving_bytes += len;
		let kept = self.leaving_of.entry(to).or_default();
		*kept = (kept.0 + 1, kept.1 + len);
		*self.leaving_way.entry(along).or_default() += 1;
		let held = self.held.entry(along).or_default();
		let was = held.0;
		held.0 += weight(len);
		held.1.push_back(hash);
		let is = held.0;
		self.weighed(along, was, is);
		self.leaving.insert(hash, leaving);
		sent
	}

	/// The way `along` held `was`, weighed, and holds `is`: it is found
	/// by that.
	fn weighed(&mut self, (to, circuit): (SocketAddr, u64), was: usize, is: usize) {
		if was > 0 {
			self.heaviest.remove(&(was, to, circuit));
			self.heaviest_of.remove(&(to, was, circuit));
		}
		if is > 0 {
			self.heaviest.insert((is, to, circuit));
			self.heaviest_of.insert((to, is, circuit));
		}
	}

	/// What was told of by `hash` is kept no more, if it was: and nothing
	/// is counted of it.
	fn unkeep(&mut self, hash: &Digest) {
		let Some(leaving) = self.leaving.remove(hash) else {
			return;
		};
		let (to, len) = (leaving.step.to, leaving.bytes.len());
		let along = (to, leaving.step.circuit);
		self.leaving_bytes = self.leaving_bytes.saturating_sub(len);
		if let Some(kept) = self.leaving_of.get_mut(&to) {
			*kept = (kept.0.saturating_sub(1), kept.1.saturating_sub(len));
			if kept.0 == 0 {
				self.leaving_of.remove(&to);
			}
		}
		if let Some(kept) = self.leaving_way.get_mut(&along) {
			*kept = kept.saturating_sub(1);
			if *kept == 0 {
				self.leaving_way.remove(&along);
			}
		}
		let Some(held) = self.held.get_mut(&along) else {
			return;
		};
		let was = held.0;
		held.0 = held.0.saturating_sub(weight(len));
		if let Some(at) = held.1.iter().position(|held| held == hash) {
			held.1.remove(at);
		}
		let is = held.0;
		if held.1.is_empty() {
			self.held.remove(&along);
		}
		self.weighed(along, was, is);
	}

	/// What `step` is carried as, if there is one: to be sent.
	fn carried(&mut self, step: Option<Step>, now: u64) -> Vec<Moved> {
		let sent = step.map_or_else(Vec::new, |step| self.carry(step, now));
		sent.into_iter().map(Moved::Send).collect()
	}

	/// A step that came whole from `from`, of the hash `hash`: whether it
	/// has not come from there before. It is remembered, so that it does
	/// not come twice: in parts, and then asked for.
	fn first(&mut self, from: SocketAddr, hash: Digest) -> bool {
		if !self.had_in.insert((from, hash)) {
			return false;
		}
		self.had.push_back((from, hash));
		if self.had.len() > HAD
			&& let Some(gone) = self.had.pop_front()
		{
			self.had_in.remove(&gone);
		}
		true
	}

	/// Whether a step of the kind `kind` that comes from `from`, along
	/// the way that the two know as `circuit`, is of a way that is here:
	/// one through this node, or one of its own. (An opening is of none
	/// yet.)
	fn known(&self, from: SocketAddr, circuit: u64, kind: u8) -> bool {
		let own = |way: &Way| way.first() == from && way.circuit() == circuit;
		match kind {
			way::FORWARD => self.relayed.holds(&(from, circuit)),
			way::BACK | way::OPENED => {
				self.ways.iter().any(own) || self.relayed.goes_on_to(&(from, circuit))
			}
			_ => true,
		}
	}

	/// Whether the step that `bytes`, which came from `from`, is a part
	/// of is being put together already.
	fn gathers(
		&self,
		from: SocketAddr,
		(circuit, kind, count): (u64, u8, u64),
		bytes: &[u8],
	) -> bool {
		let check: Option<[u8; CHECK]> = bytes
			.get(2..PART_HEAD)
			.and_then(|check| check.try_into().ok());
		check.is_some_and(|check| {
			self.gathering
				.contains_key(&(from, circuit, kind, count, check))
		})
	}

	/// A part of a step has come from `from`, at `now`: the step, if that
	/// was the last of its parts to come, and it is what its parts said.
	/// The first part of a step to come is kept if there is room: in all,
	/// and of that neighbour.
	fn gathered(
		&mut self,
		from: SocketAddr,
		(circuit, kind, count): (u64, u8, u64),
		bytes: &[u8],
		now: u64,
	) -> Option<Vec<u8>> {
		let (head, part) = bytes.split_at_checked(PART_HEAD)?;
		let (index, total) = (usize::from(head[0]), usize::from(head[1]));
		let check: [u8; CHECK] = head[2..].try_into().ok()?;
		let last = index + 1 == total;
		let fits = part.len() == PART_LEN || (last && !part.is_empty() && part.len() < PART_LEN);
		if !(2..=PARTS).contains(&total) || index >= total || !fits {
			return None;
		}
		let key = (from, circuit, kind, count, check);
		if !self.gathering.contains_key(&key) && !self.gather_room(&from) {
			return None;
		}
		let new = || Gathering {
			parts: vec![None; total],
			at: now,
		};
		if !self.gathering.contains_key(&key) {
			self.gathering_of
				.insert(crate::serve::host(&from), key, now);
		}
		let gathering = self.gathering.entry(key).or_insert_with(new);
		if gathering.parts.len() != total {
			return None;
		}
		gathering.parts[index] = Some(part.to_vec());
		if gathering.parts.iter().any(Option::is_none) {
			return None;
		}
		let parts = self.ungather(&key)?.parts;
		let whole: Vec<u8> = parts.into_iter().flatten().flatten().collect();
		let hash = blake3::hash(&whole);
		(hash[..CHECK] == check && self.first(from, hash)).then_some(whole)
	}

	/// Whether a step that comes in parts from `from` may be put together:
	/// room is made for it, if there is none. Of the host's, where it has as
	/// many as may be, the oldest; and where as many are being put together
	/// in all as may be, the oldest of the host that has the most, where
	/// this one's would then have no more: so that neighbours that send first
	/// parts and no more, however many, do not keep another's steps from
	/// being put together ([`crate::shares`]).
	fn gather_room(&mut self, from: &SocketAddr) -> bool {
		let host = crate::serve::host(from);
		let own = self.gathering_of.count(&host);
		let gone = match () {
			_ if own >= GATHERING_EACH => self.gathering_of.of(&host).next().map(|(_, key)| *key),
			_ if self.gathering.len() >= GATHERING => match self.gathering_of.room(own + 1) {
				Some(gone) => Some(gone),
				None => return false,
			},
			_ => None,
		};
		if let Some(gone) = gone {
			self.ungather(&gone);
		}
		true
	}

	/// The step that is being put together, known by `key`, is no more.
	fn ungather(&mut self, key: &Parted) -> Option<Gathering> {
		self.gathering_of.remove(key);
		self.gathering.remove(key)
	}

	/// What was told of to `from`, which asks for it by `hash`.
	pub fn object(&mut self, from: &SocketAddr, hash: &Digest) -> Option<Arc<Vec<u8>>> {
		let leaving = self
			.leaving
			.get_mut(hash)
			.filter(|leaving| leaving.step.to == *from)?;
		leaving.asked = true;
		leaving.wanted = true;
		Some(Arc::clone(&leaving.bytes))
	}

	/// The neighbour at `from` tells of a step of `length` bytes, of the
	/// hash `hash`, at `now`: whether it is to be asked for. It is not,
	/// if as many are being asked for as may be, in all or of that
	/// neighbour's host; and it is again, if it is being asked for of that
	/// neighbour.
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
			way::FORWARD | way::BACK => way::MAX_STEP,
			_ => 0,
		};
		// (Of a way that goes through this node, or is its own, by that
		// neighbour: nothing is kept of a step of any other, and none is
		// asked for.)
		let fits = length as usize <= most && length > 0 && self.known(from, circuit, kind);
		// (What came whole already, in its parts, is not asked for.)
		let had = self.had_in.contains(&(from, hash));
		if !fits || had {
			return false;
		}
		// One that is being asked for of that neighbour already, told of
		// again, is asked for again: the asking may have been refused, or
		// given up, as when as many things are being asked for as may be
		// ([`crate::sync::Sync::fetch_object`]); and a thing that is being
		// asked for is not asked for twice.
		if let Some(coming) = self.coming.get(&hash) {
			return coming.from == from;
		}
		// Where as many are asked for of the neighbour's host as may be, the
		// oldest of its way that has the most goes, where this one's would
		// then have no more; and where as many are asked for in all as may be,
		// the oldest of the host that has the most, likewise. So one opener's
		// ways, through a relay that carries everybody's, do not take the
		// room of the others; nor a few hosts the room of all.
		let (host, way) = (crate::serve::host(&from), (from, circuit));
		if self.coming_of.count(&host) >= COMING_EACH {
			let ways = self.coming_ways.get(&host);
			let own = ways.map_or(0, |ways| ways.count(&way));
			let Some(gone) = ways.and_then(|ways| ways.room(own + 1)) else {
				return false;
			};
			self.uncome(&gone);
		}
		if self.coming.len() >= COMING {
			let own = self.coming_of.count(&host);
			let Some(gone) = self.coming_of.room(own + 1) else {
				return false;
			};
			self.uncome(&gone);
		}
		let coming = Coming {
			from,
			circuit,
			kind,
			count,
			at: now,
		};
		self.coming.insert(hash, coming);
		self.coming_of.insert(host, hash, now);
		(self.coming_ways.entry(host).or_default()).insert(way, hash, now);
		true
	}

	/// What was told of by `hash` is asked for no more: what it was.
	fn uncome(&mut self, hash: &Digest) -> Option<Coming> {
		let coming = self.coming.remove(hash)?;
		let host = crate::serve::host(&coming.from);
		self.coming_of.remove(hash);
		if let Some(ways) = self.coming_ways.get_mut(&host) {
			ways.remove(hash);
			if ways.is_empty() {
				self.coming_ways.remove(&host);
			}
		}
		Some(coming)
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
		self.uncome(hash);
		(blake3::hash(bytes) == *hash && self.first(from, *hash)).then_some(step)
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
		// A part of a longer step: which is nothing until all of it has
		// come. Nothing is kept of a step of a way that is not here: which
		// is looked to when the first of its parts comes.
		let (kind, bytes) = match kind & PART {
			0 => (kind, bytes),
			_ => {
				let of = (circuit, kind & !PART, count);
				if !self.gathers(from, of, &bytes) && !self.known(from, circuit, of.1) {
					return moved;
				}
				match self.gathered(from, of, &bytes, now) {
					Some(whole) => (of.1, whole),
					None => return moved,
				}
			}
		};
		let own = |ways: &[Way]| {
			ways.iter()
				.position(|way| way.first() == from && way.circuit() == circuit)
		};
		match kind {
			way::OPEN => {
				let chance: Option<[u8; 32]> = (ctx.chance)();
				let listed = (ctx.listed)(&from);
				if let (Some(handshakes), Some(chance)) = (ctx.handshakes, chance) {
					let keys = (handshakes, &mut self.certs.bench);
					let opened = self.relayed.open(
						keys,
						from,
						(circuit, count),
						&bytes,
						&chance,
						listed,
						now,
					);
					self.put_by(from, (circuit, kind, count), &bytes);
					moved.extend(self.carried(opened, now));
				}
			}
			way::OPENED => match own(&self.ways) {
				Some(at) => {
					let Some(chance) = ctx.chance96() else {
						return moved;
					};
					let came = self.ways[at].opened(&bytes, (&chance, &mut self.certs), now);
					self.put_by(from, (circuit, kind, count), &bytes);
					moved.extend(self.came(at, came, now));
				}
				None => {
					let step = self.relayed.opened(from, circuit, &bytes, now);
					moved.extend(self.carried(step, now));
				}
			},
			way::FORWARD => {
				let fresh = self.number();
				let keys = (ctx.handshakes, &mut self.certs.bench);
				match self
					.relayed
					.forward(keys, from, circuit, count, bytes, fresh, now)
				{
					way::Out::Later(bytes) => self.put_by(from, (circuit, kind, count), &bytes),
					way::Out::Step(step) => moved.extend(self.carried(Some(step), now)),
					way::Out::Said { way, said } => moved.push(Moved::Point(way, said)),
					way::Out::Nothing => {}
				}
			}
			way::BACK => match own(&self.ways) {
				Some(at) => {
					let Some(chance) = ctx.chance96() else {
						return moved;
					};
					let came = self.ways[at].back(count, &bytes, (&chance, &mut self.certs), now);
					self.put_by(from, (circuit, kind, count), &bytes);
					moved.extend(self.came(at, came, now));
				}
				None => {
					let step = self.relayed.back(from, circuit, count, bytes, now);
					moved.extend(self.carried(step, now));
				}
			},
			way::CLOSE => {
				let step = self.relayed.close(from, circuit);
				moved.extend(self.carried(step, now));
			}
			_ => {}
		}
		moved
	}

	/// What came back along the way at `at` of this node's ways.
	fn came(&mut self, at: usize, came: Came, now: u64) -> Vec<Moved> {
		match came {
			Came::Step(step) => self.carried(Some(step), now),
			// Open: what waited for it is said along it.
			Came::Ready => {
				let (purpose, end) = (self.ways[at].purpose, self.ways[at].end().1);
				let mut moved = Vec::new();
				// A way that the wallet is reached by, open: the wallet
				// says that it is there, along it, and not along the one
				// before.
				if purpose == Purpose::Session {
					moved.push(Moved::Wallet(purpose, end, Vec::new()));
				}
				moved.extend(self.waited(at, now));
				moved
			}
			// Its last relay has the keys, if it had not: what waited for
			// that is said.
			Came::Said(said) => {
				let way = &self.ways[at];
				let mut moved = vec![Moved::Wallet(way.purpose, way.end().1, said)];
				moved.extend(self.waited(at, now));
				moved
			}
			Came::Late | Came::Later => Vec::new(),
			// Not of the way: it is given up.
			Came::Bad => {
				let way = self.ways.remove(at);
				self.carried(Some(way.closing()), now)
			}
		}
	}

	/// What waits to be said along the way at `at` of this node's ways,
	/// said: the first thing alone, where its last relay has not the keys
	/// yet, and the rest when that relay has answered.
	fn waited(&mut self, at: usize, now: u64) -> Vec<Moved> {
		let (purpose, end) = (self.ways[at].purpose, self.ways[at].end().1);
		let mut moved = Vec::new();
		let mut waiting = Vec::new();
		for waits in std::mem::take(&mut self.waiting) {
			let way = &mut self.ways[at];
			let other =
				waits.0 != purpose || waits.1.1 != end || tag_of(purpose, &waits.2) != way.tag;
			if other || !way.ready() || way.keying() {
				waiting.push(waits);
				continue;
			}
			way.awaits(now);
			let step = way.say(&waits.2);
			moved.extend(self.carried(step, now));
		}
		self.waiting = waiting;
		moved
	}

	/// Says `said` along the way that this node's wallet has for `purpose`
	/// to the node `point`, at `now`: or, if none is open, or its last
	/// relay has not the keys yet, once it is and has ([`Routed::keep`]).
	pub fn say(&mut self, purpose: Purpose, point: Listed, said: Vec<u8>, now: u64) -> Vec<Moved> {
		let tag = tag_of(purpose, &said);
		let there = |way: &Way| way.purpose == purpose && way.end().1 == point.1 && way.tag == tag;
		let of = |way: &&mut Way| there(way) && way.ready() && !way.keying();
		let Some(way) = self.ways.iter_mut().find(of) else {
			// A way that the wallet is to send by, and has not: a spare
			// goes on to the node, now.
			let moved = match self.ways.iter().any(there) {
				false => self.go_on(purpose, point, tag, now),
				true => Vec::new(),
			};
			self.waiting
				.retain(|waits| !(waits.0 == purpose && waits.1 == point && waits.2 == said));
			self.waiting.push((purpose, point, said, now));
			return moved;
		};
		way.awaits(now);
		let step = way.say(&said);
		self.carried(step, now)
	}

	/// A spare way goes on to `point`, for the wallet to send by it what
	/// `tag` says: if there is one that does not pass through that node
	/// already. What is to be sent.
	fn go_on(&mut self, purpose: Purpose, point: Listed, tag: Digest, now: u64) -> Vec<Moved> {
		let spare = |way: &Way| way.spare() && !way.passes(&point.0) && !way.passes_at(&point.1);
		let at = self.ways.iter().position(spare);
		let (Some(at), true) = (at, purpose == Purpose::Send) else {
			return Vec::new();
		};
		let Some(chance) = self.chance.take() else {
			return Vec::new();
		};
		let way = &mut self.ways[at];
		let step = way.extend(point, (&chance, &mut self.certs), now);
		(way.purpose, way.tag) = (purpose, tag);
		self.carried(step, now)
	}

	/// `points`, with those first that a spare way can go on to now: so
	/// that a wallet that is reached at several nodes is paid at one that
	/// no way has to be opened whole for.
	pub fn prefer(&self, points: &mut [SocketAddr]) {
		let whole = |point: &SocketAddr| {
			let spare = |way: &Way| way.spare() && !way.passes_at(point);
			!self.ways.iter().any(spare)
		};
		points.sort_by_key(whole);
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
		self.unpeered = None;
		self.relayed.prune(now);
		self.suspect.retain(|_, until| *until > now);
		self.certs.prune(now / 1000);
		self.waiting
			.retain(|waits| now.saturating_sub(waits.3) < WAITS);
		let old: Vec<Digest> = (self.coming.iter())
			.filter(|(_, coming)| now.saturating_sub(coming.at) >= KEPT)
			.map(|(hash, _)| *hash)
			.collect();
		for hash in old {
			self.uncome(&hash);
		}
		let old: Vec<Parted> = (self.gathering.iter())
			.filter(|(_, gathering)| now.saturating_sub(gathering.at) >= GATHERED)
			.map(|(key, _)| *key)
			.collect();
		for key in old {
			self.ungather(&key);
		}
		// (What went at once, was told of, and is not asked for a while
		// after, is asked for no more: the neighbour has it, or was not
		// told.)
		let done = |leaving: &Leaving| {
			let told = leaving.pushed && leaving.asked && !leaving.wanted;
			told && now.saturating_sub(leaving.told) >= PUSHED_KEPT
		};
		let old = |(_, leaving): &(&Digest, &Leaving)| {
			now.saturating_sub(leaving.since) >= KEPT || done(leaving)
		};
		let old: Vec<Digest> = (self.leaving.iter().filter(old))
			.map(|(hash, _)| *hash)
			.collect();
		for hash in old {
			self.unkeep(&hash);
		}
		// Ways that go nowhere, or are for nothing.
		let sessions: Vec<SocketAddr> = plan.sessions.iter().map(|point| point.1).collect();
		let wanted: Vec<(Purpose, SocketAddr, Digest)> = self
			.waiting
			.iter()
			.map(|waits| (waits.0, waits.1.1, tag_of(waits.0, &waits.2)))
			.collect();
		if self.chance.is_none() {
			self.chance = ctx.chance96();
		}
		let listed = |way: &Way| {
			let relays = way.relays().iter();
			relays.clone().all(|relay| plan.relays.contains(relay))
		};
		let mut kept = Vec::new();
		for way in std::mem::take(&mut self.ways) {
			let gone =
				way.gone(now) || (!way.ready() && now.saturating_sub(way.began) >= way::OPENING);
			let idle = now.saturating_sub(way.seen);
			let useless = match way.purpose {
				Purpose::Session => !sessions.contains(&way.end().1) || idle >= SESSION_IDLE,
				Purpose::Send => {
					let for_it = (Purpose::Send, way.end().1, way.tag);
					idle >= SEND_IDLE && !wanted.contains(&for_it)
				}
				Purpose::Spare => !plan.spares || !listed(&way),
			};
			match gone || useless {
				true => {
					if gone && way.unanswered() {
						self.suspect.insert(way.first(), now + SUSPECT_FOR);
					}
					moved.extend(self.carried(Some(way.closing()), now));
				}
				false => kept.push(way),
			}
		}
		self.ways = kept;
		// Ways that are wanted: to each node the wallet is reached at, and
		// to each that something waits to be said to.
		let mut ends: Vec<(Purpose, Listed, Digest)> = plan
			.sessions
			.iter()
			.map(|point| (Purpose::Session, *point, [0; 32]))
			.collect();
		for (purpose, point, said, _) in &self.waiting {
			let end = (*purpose, *point, tag_of(*purpose, said));
			if !ends.contains(&end) {
				ends.push(end);
			}
		}
		for (purpose, point, tag) in ends {
			let there =
				|way: &Way| way.purpose == purpose && way.end().1 == point.1 && way.tag == tag;
			if self.ways.iter().any(there) {
				continue;
			}
			let mut begun = self.go_on(purpose, point, tag, now);
			if !self.ways.iter().any(there) {
				begun = self.begin(plan, ctx, (purpose, tag), Some(point), now);
			}
			moved.extend(begun);
		}
		// Spares: as many as are kept, each saying now and then that it
		// is there yet (which is also what its last relay has the keys
		// by).
		let spares = |ways: &[Way]| {
			let spare = |way: &&Way| way.purpose == Purpose::Spare;
			ways.iter().filter(spare).count()
		};
		while plan.spares && spares(&self.ways) < SPARES {
			let begun = self.begin(plan, ctx, (Purpose::Spare, [0; 32]), None, now);
			if begun.is_empty() {
				break;
			}
			moved.extend(begun);
		}
		for at in 0..self.ways.len() {
			let way = &mut self.ways[at];
			let due = way.said == 0 || now.saturating_sub(way.said) >= SPARE_SAYS;
			let open = way.purpose == Purpose::Spare && way.ready() && !way.keying();
			if open && due {
				way.said = now.max(1);
				way.awaits(now);
				let step = way.say(&[way::PING]);
				moved.extend(self.carried(step, now));
			}
		}
		// What a neighbour was told of and has not asked for.
		for leaving in self.leaving.values_mut() {
			if !leaving.asked && now.saturating_sub(leaving.told) >= TELL_AGAIN {
				leaving.told = now;
				// (What went at once is told of this once.)
				leaving.asked = leaving.pushed;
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

	/// Begins a way for `purpose` (and, of one that the wallet sends by,
	/// for what `tag` says) to `point`, through two other relays of the
	/// plan's drawn by chance (or as many as there are), the first a
	/// peer: none of them this node's own, and none, while there are
	/// others, that lately did not answer. With no `point`, a spare:
	/// through two relays alone, where there is a third to go on to, and
	/// not the two that another spare is through, where there are others.
	///
	/// The first relay sees where the node is, and is never a node that
	/// knows the wallet by its id (the way's own end, or another that the
	/// wallet is reached at) while any other relay is listed: if no such
	/// other is a peer yet, the way waits for one, and is not begun. Nor
	/// is a way ever begun at its own end, with no relay before it. (A
	/// relay that lately did not answer is gone by all the same, where it
	/// is the only one that will do: so that whoever has it not answer
	/// for a while has the way wait, or go by it, and never by a node
	/// that knows the wallet.)
	fn begin(
		&mut self,
		plan: &Plan,
		ctx: &mut Ctx,
		(purpose, tag): (Purpose, Digest),
		point: Option<Listed>,
		now: u64,
	) -> Vec<Moved> {
		let Some(chance) = ctx.chance96() else {
			return Vec::new();
		};
		let end = point.map(|point| point.0);
		let others = |relay: &&Listed| Some(relay.0) != end && Some(relay.0) != plan.own;
		let mut others: Vec<Listed> = plan.relays.iter().filter(others).copied().collect();
		if point.is_none() && others.len() < 3 {
			return Vec::new();
		}
		let fresh = |relay: &Listed| !self.suspect.contains_key(&relay.1);
		let draw = |at: usize, of: usize| {
			let bytes = chance[64 + 8 * at..72 + 8 * at].try_into();
			let drawn = u64::from_le_bytes(bytes.expect("eight bytes")) as usize;
			drawn % of
		};
		// The first: a peer, which can be told; and none that knows the
		// wallet by its id, while one that does not is listed.
		let reached = |relay: &Listed| plan.sessions.contains(relay);
		let unknown = others.iter().any(|relay| !reached(relay));
		let first = |relay: &&Listed| plan.peers.contains(&relay.1) && !(unknown && reached(relay));
		let mut firsts: Vec<Listed> = others.iter().filter(first).copied().collect();
		if firsts.iter().any(fresh) {
			firsts.retain(fresh);
		}
		if firsts.is_empty() {
			// (Of those that would do, were they peers: which the node
			// seeks as it seeks its seeds.)
			let would = others.iter().filter(|&relay| !(unknown && reached(relay)));
			self.unpeered = Some(would.count());
			return Vec::new();
		}
		let first = firsts.swap_remove(draw(0, firsts.len()));
		others.retain(|relay| relay.0 != first.0);
		let mut path = Vec::with_capacity(3);
		path.push(first);
		if others.iter().any(fresh) {
			others.retain(fresh);
		}
		// (A spare is not through the two that another is, in either
		// order: so that between them they go on to any node.)
		let taken = |second: &Listed| {
			let same = |way: &Way| way.passes(&first.0) && way.passes(&second.0);
			let spare = |way: &&Way| way.purpose == Purpose::Spare;
			self.ways.iter().filter(spare).any(same)
		};
		if point.is_none() && others.iter().any(|second| !taken(second)) {
			others.retain(|second| !taken(second));
		}
		if !others.is_empty() {
			path.push(others.swap_remove(draw(1, others.len())));
		}
		path.extend(point);
		let circuit = self.number();
		let (mut way, step) = Way::begin(circuit, path, purpose, (&chance, &mut self.certs), now);
		way.tag = tag;
		self.ways.push(way);
		self.carried(Some(step), now)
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
						// (Said once it is signed, where that is done
						// beside.)
						false => match online.bound_for(bind, &id) {
							Some(bound) => made(way::HERE, &[&bound]),
							None => continue,
						},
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
					let said = match sealed::sealed_answers(&bytes) {
						Some(_) => (Purpose::Session, made(way::REPLY, &[&bytes])),
						None => {
							let claim = self.claim(&id, &point.0, ctx);
							(Purpose::Send, made(way::GIVE, &[&claim, &bytes]))
						}
					};
					moved.extend(self.say(said.0, point, said.1, now));
				}
				// That a message that came down the wallet's way was taken; or
				// that it would not be, which is said after its id, so many times a
				// minute ([`REFUSED_A_MINUTE`]).
				online::Out::Notice(_, id, notice) => {
					if self.taken.remove(&id).is_none() {
						continue;
					}
					let said = match notice {
						Notice::Taken => made(way::TAKEN, &[&id]),
						// (Along a way that is open to that node, and
						// none other: nothing is waited on for it.)
						Notice::Refused if self.open_at(point) && self.refusing(now) => {
							made(way::TAKEN, &[&id, &[notice.code()]])
						}
						_ => continue,
					};
					moved.extend(self.say(Purpose::Session, point, said, now));
				}
				// What came along a way whole is had: as if it had been asked
				// for.
				online::Out::Fetch(_, object, hash) => {
					let Some((bytes, _)) = self.stash.remove(&hash) else {
						continue;
					};
					self.stash_bytes = self.stash_bytes.saturating_sub(bytes.len());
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

	/// How many listed relays a way waits for one of to be a peer, as it
	/// may be first on the way only then ([`Routed::begin`]): the first
	/// time that one waits, when the ways were last looked to, after none
	/// did. So that it is told once, and not each time.
	pub fn unpeered(&mut self) -> Option<usize> {
		match (self.unpeered, self.told_unpeered) {
			(Some(count), false) => {
				self.told_unpeered = true;
				Some(count)
			}
			(None, true) => {
				self.told_unpeered = false;
				None
			}
			_ => None,
		}
	}

	/// What this node claims the message `id` by, that it gives along a
	/// way to the relay `relay` ([`crate::relay::Claim`]): of its secret,
	/// which nobody else knows, of the id, so that what it claims one
	/// message by says nothing of another, and of the relay, so that what
	/// one relay was given it by is no claim at another. The same each time
	/// that it gives it there, down whatever way; nothing, if there is no
	/// chance to make the secret of.
	fn claim(&mut self, id: &Digest, relay: &Digest, ctx: &mut Ctx) -> Digest {
		if self.claim_key.is_none() {
			self.claim_key = (ctx.chance)();
		}
		self.claim_key.map_or([0; 32], |key| {
			blake3::keyed_hash(&key, &[*relay, *id].concat())
		})
	}

	/// Whether the wallet's way to be reached by at `point` is open.
	fn open_at(&self, point: Listed) -> bool {
		let at = |way: &Way| way.purpose == Purpose::Session && way.end().1 == point.1;
		self.ways
			.iter()
			.any(|way| at(way) && way.ready() && !way.keying())
	}

	/// Whether the wallet may say, at `now`, that it would not take what
	/// came down its way: so many times a minute ([`REFUSED_A_MINUTE`]).
	fn refusing(&mut self, now: u64) -> bool {
		while (self.refused.front()).is_some_and(|at| now.saturating_sub(*at) >= 60_000) {
			self.refused.pop_front();
		}
		if self.refused.len() >= REFUSED_A_MINUTE {
			return false;
		}
		self.refused.push_back(now);
		true
	}

	/// Keeps `bytes`, which came along a way whole, for the wallet to be
	/// given if it asks for what has the hash `hash`: and lets go of what
	/// was kept too long, and of the first kept, while more is kept than
	/// may be. And of the ids of messages that came down the wallet's
	/// way, likewise.
	fn stashed(&mut self, hash: Digest, bytes: &[u8], now: u64) {
		if let Some((was, _)) = self.stash.insert(hash, (bytes.to_vec(), now)) {
			self.stash_bytes = self.stash_bytes.saturating_sub(was.len());
		}
		self.stash_bytes += bytes.len();
		self.stashed.push_back((now, hash));
		while let Some(&(at, first)) = self.stashed.front() {
			let late = now.saturating_sub(at) >= STASH_FOR;
			if !late && self.stash_bytes <= STASH_MOST {
				break;
			}
			self.stashed.pop_front();
			// (Not of one that was kept again since, which is in the order
			// again further on.)
			if self.stash.get(&first).is_some_and(|(_, kept)| *kept == at) {
				let (gone, _) = self.stash.remove(&first).expect("one that is kept");
				self.stash_bytes = self.stash_bytes.saturating_sub(gone.len());
			}
		}
		while let Some(&(at, first)) = self.took.front() {
			let late = now.saturating_sub(at) >= STASH_FOR;
			if !late && self.taken.len() <= TAKEN_MOST {
				break;
			}
			self.took.pop_front();
			if self.taken.get(&first) == Some(&at) {
				self.taken.remove(&first);
			}
		}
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
			// (And after it, 1, if it is held at the end of another way of
			// another node's that has the same wallet: [`Relay::still`].)
			(Purpose::Session, way::HELD | way::HERE_HELD) => {
				let (said, twice) = match rest.len() {
					41 if rest[40] == 1 => (&rest[..40], true),
					_ => (rest, false),
				};
				match id_seq(said) {
					Some((id, seq)) => (
						Vec::new(),
						online.state(point, &id, seq, twice).into_iter().collect(),
					),
					None => return (Vec::new(), Vec::new(), Vec::new()),
				}
			}
			// A message for the wallet: had as if it was offered and asked
			// for, and said to have come.
			(Purpose::Session, way::TAKE) => {
				let (Some(to), id) = (sealed::sealed_to(rest), sealed::sealed_id(rest)) else {
					return (Vec::new(), Vec::new(), Vec::new());
				};
				self.stashed(id, rest, now);
				self.taken.insert(id, now);
				self.took.push_back((now, id));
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
				self.stashed(hash, rest, now);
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
			// (That the node was told what became of a message that came
			// down the way: which is nothing to the wallet, but that the
			// way still goes there.)
			(Purpose::Session, way::NOTED) => (Vec::new(), Vec::new()),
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
				self.stashed(id, rest, now);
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
			way::GIVE => {
				if let Some((claim, bytes)) = rest.split_first_chunk::<32>() {
					// (Nothing, of one that claims it by nothing.)
					let claim = Some(*claim).filter(|claim| *claim != [0; 32]);
					acts.extend(relay.give_claimed(way, bytes.to_vec(), claim, now));
				}
			}
			way::REPLY => acts.extend(relay.give(way, rest.to_vec(), now)),
			way::TAKEN => {
				let said = match rest.get(32) {
					None => Some(Notice::Taken),
					Some(code) if rest.len() == 33 => Notice::of(*code),
					Some(_) => None,
				};
				if let (Some(id), Some(said)) = (rest.get(..32), said) {
					// (Answered, as all else that a wallet says along its
					// way is: what the wallet knows the way to go there yet
					// by. Unanswered, it would give the way up as one that
					// goes nowhere, and be out of reach until it had
					// another: and anyone that sends it what it does not
					// take would have it so as often as they liked.)
					acts.push(Act::Say(way, made(way::NOTED, &[id])));
					let id = id.try_into().expect("32 bytes");
					acts.extend(relay.came_down(way, &id, said));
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
					moved.extend(self.carried(step, now));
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
	use crate::name::Name;
	use crate::online::{Event, Online};
	use crate::relay::{Act, Relay, Where};
	use crate::routed::{Ctx, Listed, Moved, Plan, Routed, Sent};
	use crate::sealed::id_of;
	use crate::slate::Slate;
	use crate::slhdsa;
	use crate::subname;
	use crate::way::{self, Purpose, Step, Way};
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
		chance_after(0)
	}

	/// The same, from the count `count` on: so that what is drawn is not
	/// what was drawn before.
	fn chance_after(mut count: u64) -> impl FnMut() -> Option<[u8; 32]> {
		move || {
			count += 1;
			Some(crate::blake3::hash(&count.to_le_bytes()))
		}
	}

	/// A node of the network of the tests: its wallet, its ways, and, of a
	/// relay, what it holds.
	struct Node {
		key: slhdsa::SecretKey,
		/// Of a relay: its handshake keys.
		keys: Option<crate::onion::Handshakes>,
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
		/// Whether the wallets that are no relays keep spare ways.
		spares: bool,
		/// What was said at a point, and to a wallet from one, at which
		/// node: kept while the nodes all keep to the rules.
		said: Vec<(SocketAddr, Moved)>,
		/// Whether some of what the nodes are given is not as a node that
		/// keeps to the rules gives it ([`Net::given_by_any`]): so that
		/// what a node does of it is not held to be what it does among
		/// such.
		lenient: bool,
		drawn: u64,
	}

	impl Net {
		fn new() -> Self {
			let mut nodes = HashMap::new();
			let mut relays = Vec::new();
			for host in [1u8, 2, 3, 4, 5, 10, 20] {
				let key = slhdsa::keygen(&[host; 32]);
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
						keys: (host < 10).then(|| crate::onion::relay_of(host, T / 1000).1),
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
				spares: false,
				said: Vec::new(),
				lenient: false,
				drawn: 0,
			}
		}

		/// Random bytes for what a node does next. The same each time,
		/// as the tests that say what is drawn have them: but where the
		/// nodes are given what none that keeps to the rules gives, and
		/// begin again what they began before, others each time, as a
		/// node's are. (What a node begins twice with the same bytes is
		/// the same thing twice, which no node takes twice.)
		fn chance(&mut self) -> impl FnMut() -> Option<[u8; 32]> + use<> {
			if self.lenient {
				self.drawn += 1 << 20;
			}
			chance_after(self.drawn)
		}

		/// Gives the node `here` what `given` says, as whoever does not
		/// keep to the rules may: a step from a neighbour, something said
		/// at it as a point, or something said to its wallet from one.
		/// And has all that comes of it done.
		fn given_by_any(&mut self, here: SocketAddr, given: Moved, now: u64) {
			self.lenient = true;
			let Moved::Send(Sent::Whole(step)) = given else {
				return self.run(here, vec![given], now);
			};
			// (A step is from `step.to`, here: there being no other place
			// for whom it is from.)
			let relays = self.relays.clone();
			let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
			let mut chance = self.chance();
			let node = self.nodes.get_mut(&here).unwrap();
			let mut ctx = Ctx {
				handshakes: node.keys.as_ref(),
				listed: &listed,
				chance: &mut chance,
			};
			let numbers = (step.circuit, step.kind, step.count);
			let more = node
				.routed
				.step(&mut ctx, step.to, numbers, step.bytes, now);
			self.run(here, more, now);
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
			let mut chance = self.chance();
			while let Some((here, moved)) = queue.pop() {
				if !self.lenient && !matches!(moved, Moved::Send(..)) {
					self.said.push((here, moved.clone()));
				}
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
								// (Told of, having gone in its parts already:
								// which the neighbour has, and asks for nothing.)
								let node = self.nodes.get_mut(&to).unwrap();
								let step = (circuit, kind, count);
								if !node.routed.told(here, step, (hash, length), now) {
									continue;
								}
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
							handshakes: node.keys.as_ref(),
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
						assert!(self.lenient || acts.is_empty(), "{:?}", acts);
						queue.extend(more.into_iter().map(|moved| (here, moved)));
					}
					Moved::Wallet(purpose, point, said) => {
						let node = self.nodes.get_mut(&here).unwrap();
						let mut ctx = Ctx {
							handshakes: None,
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
						assert!(self.lenient || direct.is_empty());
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
			let (mut random, mut signing) = (self.chance(), self.chance());
			let node = self.nodes.get_mut(&here).unwrap();
			let own = node.relay.as_ref().map(|_| id_of(node.key.public_key()));
			let plan = Plan {
				relays: &relays,
				sessions: points,
				peers: &peers,
				own,
				spares: self.spares && node.relay.is_none(),
			};
			let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
			let onion = |addr: &SocketAddr| relays.iter().find(|relay| relay.1 == *addr).copied();
			let mut ctx = Ctx {
				handshakes: None,
				listed: &listed,
				chance: &mut random,
			};
			let mut moved = node.routed.keep(&plan, &mut ctx, now);
			// A relay lets go of what it has held long, and of what was
			// held for ways that are no more: as a node's does, each
			// time that it looks.
			if let Some(relay) = node.relay.as_mut() {
				let acts = relay.tick(now);
				relay.ways_gone(|way| !node.routed.holds(way));
				moved.extend(node.routed.down(acts, now).0);
			}
			let ids: Vec<Digest> = [node.online.id()]
				.into_iter()
				.chain(node.online.names().copied())
				.collect();
			let nodes: Vec<_> = (points.iter())
				.flat_map(|point| ids.iter().map(|id| (point.1, *id)))
				.collect();
			let (outs, events) = node.online.tick(&nodes, now, &mut signing);
			let (direct, more, more_events) =
				node.routed
					.wallet(&mut node.online, outs, (&onion, &values), &mut ctx, now);
			assert!(self.lenient || direct.is_empty());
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
	fn routed_stash_bounded() {
		// What came along a way whole and the wallet never took, as what
		// was not for it, is let go after a while: and no more is kept
		// at once than so much, however fast it comes.
		use crate::routed::{STASH_FOR, STASH_MOST, TAKEN_MOST};
		let mut routed = Routed::new(0);
		let big = vec![7u8; 256 << 10];
		for at in 0..200u32 {
			let mut hash = [0; 32];
			hash[..4].copy_from_slice(&at.to_le_bytes());
			routed.stashed(hash, &big, 1000 + u64::from(at));
			routed.taken.insert(hash, 1000 + u64::from(at));
			routed.took.push_back((1000 + u64::from(at), hash));
			assert!(routed.stash_bytes <= STASH_MOST + big.len());
		}
		let kept: usize = routed.stash.values().map(|(bytes, _)| bytes.len()).sum();
		assert_eq!(kept, routed.stash_bytes);
		assert!(kept <= STASH_MOST && !routed.stash.is_empty());
		// Later than they may be kept: all let go, but the last.
		let later = 1000 + 200 + STASH_FOR;
		routed.stashed([9; 32], b"small", later);
		assert_eq!(routed.stash.len(), 1);
		assert_eq!(routed.stash_bytes, 5);
		assert!(routed.taken.is_empty());
		// And of the ids, no more than so many.
		for at in 0..2 * TAKEN_MOST as u32 {
			let mut id = [1; 32];
			id[..4].copy_from_slice(&at.to_le_bytes());
			routed.taken.insert(id, later);
			routed.took.push_back((later, id));
			routed.stashed([9; 32], b"small", later);
		}
		assert!(routed.taken.len() <= TAKEN_MOST + 1);
	}

	#[test]
	fn routed_leaving_bytes() {
		// What is told of to neighbours and kept for them is bounded by
		// its bytes: steps of the longest a way carries are kept until
		// they come to the bound, and then no more, until what is kept
		// is old and let go.
		let mut routed = Routed::new(1 << 32);
		// (To many neighbours, each along a way of its own: so that it is
		// the whole that is come to, and no share of it.)
		let step = |count: u64| Step {
			to: at(1 + (count % 16) as u8),
			circuit: count,
			kind: way::FORWARD,
			count,
			bytes: vec![count as u8; way::MAX_STEP],
		};
		let fits = super::LEAVING_BYTES / way::MAX_STEP;
		for count in 0..fits as u64 {
			assert!(!routed.carry(step(count), T).is_empty(), "{}", count);
		}
		// (Another, along a way that holds none: by turns, and no more is
		// kept.)
		assert!(!routed.carry(step(fits as u64), T).is_empty());
		assert_eq!(routed.leaving_bytes, fits * way::MAX_STEP);
		// (One that is short goes whole, and is kept by nobody.)
		let short = Step {
			bytes: vec![0; way::STEPPED],
			..step(0)
		};
		assert!(matches!(routed.carry(short, T)[..], [Sent::Whole(_)]));
		// Old, they are let go: and there is room again.
		let plan = Plan {
			relays: &[],
			sessions: &[],
			peers: &[],
			own: None,
			spares: false,
		};
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		routed.keep(&plan, &mut ctx, T + super::KEPT);
		assert_eq!(routed.leaving_bytes, 0);
		assert!(!routed.carry(step(fits as u64), T + super::KEPT).is_empty());
	}

	#[test]
	fn routed_pushed() {
		// A step of a few datagrams goes at once, in parts: the neighbour
		// has it when the last of them has come, in whatever order, and
		// has it once. Should a part be lost, the step is told of once, a
		// little later, and asked for as anything is.
		let (mut here, mut there) = (Routed::new(1), Routed::new(2));
		let step = |count: u64, len: usize| Step {
			to: at(2),
			circuit: 7,
			kind: way::FORWARD,
			count,
			bytes: (0..len).map(|at| (at as u64 * 31 + count) as u8).collect(),
		};
		let parts = |sent: Vec<Sent>| -> Vec<Step> {
			let part = |sent: Sent| match sent {
				Sent::Whole(step) => step,
				other => panic!("{:?}", other),
			};
			sent.into_iter().map(part).collect()
		};
		let whole = step(3, 5000);
		let sent = parts(here.carry(whole.clone(), T));
		assert_eq!(sent.len(), 5);
		let part = |step: &Step| step.kind == way::FORWARD | super::PART && step.count == 3;
		assert!(sent.iter().all(part));
		assert!(sent.iter().all(|step| step.bytes.len() <= way::STEPPED));
		let of = (7, way::FORWARD, 3);
		let mut gathered = Vec::new();
		for part in sent.iter().rev().chain([&sent[2]]) {
			gathered.extend(there.gathered(at(1), of, &part.bytes, T));
		}
		assert_eq!(gathered, std::slice::from_ref(&whole.bytes));
		// Its parts again: not again. Nor is it asked for, told of by the
		// one that sent it: but by another it would be.
		for part in &sent {
			assert_eq!(there.gathered(at(1), of, &part.bytes, T), None);
		}
		let hash = crate::blake3::hash(&whole.bytes);
		for from in [1, 3] {
			there.relayed.hold_blank((at(from), 7), T);
		}
		assert!(!there.told(at(1), of, (hash, 5000), T));
		assert!(there.told(at(3), of, (hash, 5000), T));
		// A part lost: nothing comes of the others. It is told of, once.
		let lost = step(4, 13_000);
		let sent = parts(here.carry(lost.clone(), T));
		assert_eq!(sent.len(), 12);
		let of = (7, way::FORWARD, 4);
		for part in &sent[1..] {
			assert_eq!(there.gathered(at(1), of, &part.bytes, T), None);
		}
		let plan = Plan {
			relays: &[],
			sessions: &[],
			peers: &[],
			own: None,
			spares: false,
		};
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		assert!(
			here.keep(&plan, &mut ctx, T + super::TELL_AGAIN - 1)
				.is_empty()
		);
		let told = here.keep(&plan, &mut ctx, T + super::TELL_AGAIN);
		let hash = crate::blake3::hash(&lost.bytes);
		// (Both steps are told of: the one that came whole is not asked
		// for.)
		let tells: Vec<Digest> = (told.iter())
			.map(|moved| match moved {
				Moved::Send(Sent::Told { hash, to, .. }) if *to == at(2) => *hash,
				other => panic!("{:?}", other),
			})
			.collect();
		assert_eq!(tells.len(), 2);
		assert!(tells.contains(&hash));
		assert!(
			here.keep(&plan, &mut ctx, T + 3 * super::TELL_AGAIN)
				.is_empty()
		);
		assert!(there.told(at(1), of, (hash, 13_000), T + 400));
		let bytes = here.object(&at(2), &hash).unwrap();
		assert_eq!(there.fetched(at(1), &hash, &bytes), Some(of));
		// The part that was late comes after all: the step does not come
		// twice.
		assert_eq!(there.gathered(at(1), of, &sent[0].bytes, T + 500), None);
		// What is not a part of anything: nothing.
		let sent = parts(here.carry(step(5, 3000), T));
		let of = (7, way::FORWARD, 5);
		let mut changed = sent[0].bytes.clone();
		changed[20] ^= 1;
		assert_eq!(there.gathered(at(1), of, &changed, T), None);
		assert_eq!(there.gathered(at(1), of, &sent[1].bytes, T), None);
		assert_eq!(there.gathered(at(1), of, &sent[2].bytes, T), None);
		for head in [[0, 1], [0, 17], [3, 3], [0, 0]] {
			let mut wrong = sent[0].bytes.clone();
			wrong[..2].copy_from_slice(&head);
			assert_eq!(there.gathered(at(1), of, &wrong, T), None, "{:?}", head);
		}
		assert_eq!(there.gathered(at(1), of, &sent[0].bytes[..9], T), None);
		// What was begun and never ended is let go.
		assert_eq!(there.gathered(at(1), of, &sent[1].bytes, T), None);
		assert!(!there.gathering.is_empty());
		there.keep(&plan, &mut ctx, T + super::GATHERED);
		assert!(there.gathering.is_empty());
		// One datagram goes whole; and what is longer than goes at once
		// is told of, and asked for.
		let short = here.carry(step(6, way::STEPPED), T);
		assert!(matches!(&short[..], [Sent::Whole(step)] if step.kind == way::FORWARD));
		assert_eq!(
			parts(here.carry(step(7, super::PUSHED), T)).len(),
			super::PARTS
		);
		let long = here.carry(step(8, super::PUSHED + 1), T);
		assert!(matches!(&long[..], [Sent::Told { .. }]));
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
		let key = slhdsa::keygen(&[3; 32]);
		let mut online = Online::new(key, T, &mut chance()).unwrap();
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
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
			key: vec![0; crate::slhdsa::PK_LEN],
			signature: vec![0; crate::slhdsa::SIG_LEN],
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
			handshakes: None,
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
	fn routed_session_kept_after_taken() {
		// A wallet that is paid down its way says that the message came
		// (TAKEN): which its relay answers, as it answers all else that is
		// said along the way. So the way is not given up as one that goes
		// nowhere, ten seconds after, when nothing else was said along it
		// in that while: the wallet is reached by it as before, and the
		// relay holds it there.
		let mut net = Net::new();
		let (payer, paid) = (at(10), at(20));
		let point = net.relays[2];
		net.tick(paid, &[point], T + 1000);
		net.tick(paid, &[point], T + 2000);
		let circuits = |net: &Net| -> Vec<u64> {
			let session = |way: &&Way| way.purpose == Purpose::Session;
			(net.nodes[&paid].routed.ways.iter())
				.filter(session)
				.map(Way::circuit)
				.collect()
		};
		let before = circuits(&net);
		assert_eq!(before.len(), 1);
		let to = net.nodes[&paid].online.id();
		let slate = Slate::begun([7; 16], (5, 1), [2; 32], b"", b"");
		net.nodes
			.get_mut(&payer)
			.unwrap()
			.online
			.pay((to, false), slate.clone(), vec![point.1], T + 3000)
			.unwrap();
		net.tick(payer, &[], T + 3000);
		net.tick(payer, &[], T + 3100);
		assert!(
			(net.events.iter())
				.any(|(at_, event)| *at_ == paid && matches!(event, Event::Asked(..)))
		);
		// What the wallet said last along its way, TAKEN, was answered.
		let noted = |(at_, moved): &(SocketAddr, Moved)| {
			*at_ == paid
				&& matches!(moved, Moved::Wallet(Purpose::Session, _, said) if said.first() == Some(&way::NOTED))
		};
		assert!(net.said.iter().any(noted));
		// Less than the wallet waits to say that it is there again, and
		// more than an answer is waited for.
		let mut now = T + 3100;
		while now < T + 2000 + crate::online::SAY_EVERY - 1000 {
			now += 1000;
			net.tick(paid, &[point], now);
		}
		assert_eq!(circuits(&net), before, "the way was given up");
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		assert!(relay.session(&to).is_some());
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_paid_by_many_each_message_comes_or_its_payer_is_told() {
		// A wallet is paid by forty in four seconds, as a shop or a faucet
		// is: each payer gives its message at the relay that the wallet is
		// reached at, and, hearing nothing of it, gives it again every so
		// often (RESEND) for as long as a payer waits on a relay (WAIT).
		// Each message comes to the wallet in that while, or its payer is
		// told that it is not passed on, and may go elsewhere at once: none
		// is let fall with nothing said, and held to be on its way all the
		// same, so that giving it again does nothing.
		use crate::online::{RESEND, WAIT};
		use crate::relay::Notice;
		use crate::sealed::{Announced, KIND_SLATE, seal, sealed_id};
		const PAYERS: u64 = 40;
		const APART: u64 = 100;
		let mut net = Net::new();
		let paid = at(20);
		let point = net.relays[2];
		net.tick(paid, &[point], T + 1000);
		net.tick(paid, &[point], T + 2000);
		let to = net.nodes[&paid].online.id();
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		let session = relay.session(&to).expect("held at the end of the way");
		let announce = session.announce.clone();
		let read = Announced::read(&announce, T / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[7; 64]);
		// Each payer's slate, sealed to the wallet, and the way that the
		// payer gives it down: a way of its own each, which the relay
		// holds all the while, as it holds the way of one that waits.
		let payer = |count: u64| {
			let slate = Slate::begun([count as u8; 16], (5, 1), [2; 32], b"", b"");
			let chance = [count as u8; 32];
			let sealed = seal(
				&read,
				reply.public_key(),
				KIND_SLATE,
				&slate.to_bytes(),
				&chance,
			);
			((at(10), 1000 + count), sealed.unwrap())
		};
		let payers: Vec<((SocketAddr, u64), Vec<u8>)> = (0..PAYERS).map(payer).collect();
		let begun = T + 3000;
		for (way, _) in &payers {
			let node = net.nodes.get_mut(&point.1).unwrap();
			node.routed.relayed.hold_blank(*way, begun);
		}
		// The messages that came to the wallet, and were opened by it.
		let came = |net: &Net| -> Vec<Digest> {
			let asked = |(at_, event): &(SocketAddr, Event)| match event {
				Event::Asked(asked) if *at_ == paid => Some(asked.id),
				_ => None,
			};
			net.events.iter().filter_map(asked).collect()
		};
		// A payer begins every tenth of a second, and every node looks to
		// what it keeps as often.
		let mut told = vec![false; payers.len()];
		let mut now = begun;
		while now < begun + PAYERS * APART + WAIT {
			for relay in net.relays.clone() {
				net.tick(relay.1, &[], now);
			}
			net.tick(paid, &[point], now);
			let there = came(&net);
			for (count, (way, sealed)) in payers.iter().enumerate() {
				let since = now.checked_sub(begun + count as u64 * APART);
				let due = since.is_some_and(|since| since < WAIT && since % RESEND == 0);
				if !due || told[count] || there.contains(&sealed_id(sealed)) {
					continue;
				}
				let node = net.nodes.get_mut(&point.1).unwrap();
				let claim = Some([count as u8 + 1; 32]);
				let relay = node.relay.as_mut().unwrap();
				let acts = relay.give_claimed(*way, sealed.clone(), claim, now);
				// (Told down its own way that the message is not passed on.)
				let not = [Notice::Refused.code(), Notice::Offline.code()];
				let refused = |act: &Act| {
					matches!(act, Act::Say(down, said)
						if down == way && said[0] == way::NOTICE && not.contains(&said[33]))
				};
				told[count] = acts.iter().any(refused);
				let (moved, _) = node.routed.down(acts, now);
				net.run(point.1, moved, now);
			}
			now += APART;
		}
		let there = came(&net);
		// (The first, given with the way empty, came: the wallet is reached
		// and opens what these payers seal.)
		assert!(there.contains(&sealed_id(&payers[0].1)));
		let lost = |(count, (_, sealed)): &(usize, &((SocketAddr, u64), Vec<u8>))| {
			!told[*count] && !there.contains(&sealed_id(sealed))
		};
		let lost = payers.iter().enumerate().filter(lost).count();
		assert_eq!(
			lost, 0,
			"{} of {} messages never came to the wallet, though given again until the payer gave the relay up: and nothing was said of them",
			lost, PAYERS
		);
	}

	/// A network whose wallet, at node 20, is reached at one relay by a
	/// way: the network, that relay, the wallet's id, and what the wallet
	/// announced there.
	fn reached() -> (Net, Listed, Digest, Vec<u8>) {
		let mut net = Net::new();
		let point = net.relays[2];
		net.tick(at(20), &[point], T + 1000);
		net.tick(at(20), &[point], T + 2000);
		let to = net.nodes[&at(20)].online.id();
		let relay = net.nodes[&point.1].relay.as_ref().unwrap();
		let session = relay.session(&to).expect("held at the end of the way");
		let announce = session.announce.to_vec();
		(net, point, to, announce)
	}

	/// As many slates as `many`, each of another payer, sealed to the
	/// wallet that announced `announce`.
	fn slates_for(announce: &[u8], many: u64) -> Vec<Vec<u8>> {
		use crate::sealed::{Announced, KIND_SLATE, seal};
		let read = Announced::read(announce, T / 1000).unwrap();
		let reply = crate::mlkem::keygen(&[7; 64]);
		let sealed = |count: u64| {
			let slate = Slate::begun([count as u8; 16], (5, 1), [2; 32], b"", b"");
			let chance = crate::blake3::hash(&count.to_le_bytes());
			let body = slate.to_bytes();
			seal(&read, reply.public_key(), KIND_SLATE, &body, &chance).unwrap()
		};
		(0..many).map(sealed).collect()
	}

	/// The ids of the messages that came to the wallet at node 20, and
	/// were opened by it.
	fn came_to_wallet(net: &Net) -> Vec<Digest> {
		let asked = |(at_, event): &(SocketAddr, Event)| match event {
			Event::Asked(asked) if *at_ == at(20) => Some(asked.id),
			_ => None,
		};
		net.events.iter().filter_map(asked).collect()
	}

	/// Every relay, and the wallet that is reached at `point`, looks to
	/// what it keeps, at `now`.
	fn all_look(net: &mut Net, point: Listed, now: u64) {
		for relay in net.relays.clone() {
			net.tick(relay.1, &[], now);
		}
		net.tick(at(20), &[point], now);
	}

	/// Whoever is at the end of the way `way` gives `sealed` at the relay
	/// `point`, at `now`, claimed by `claim`: and all that comes of it is
	/// done. Whether they are told, down that way, that it is not passed
	/// on.
	fn given_down(
		net: &mut Net,
		point: Listed,
		(way, claim): ((SocketAddr, u64), Option<Digest>),
		sealed: &[u8],
		now: u64,
	) -> bool {
		use crate::relay::Notice;
		let node = net.nodes.get_mut(&point.1).unwrap();
		let relay = node.relay.as_mut().unwrap();
		let acts = relay.give_claimed(way, sealed.to_vec(), claim, now);
		let not = [Notice::Refused.code(), Notice::Offline.code()];
		let refused = |act: &Act| {
			matches!(act, Act::Say(down, said)
				if *down == way && said[0] == way::NOTICE && not.contains(&said[33]))
		};
		let told = acts.iter().any(refused);
		let (moved, _) = node.routed.down(acts, now);
		net.run(point.1, moved, now);
		told
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_paid_by_more_at_once_than_a_way_lets_pass_each_message_comes_or_its_payer_is_told() {
		// A wallet is paid by fifty-six within a second, as a shop is at
		// its busiest, or an address that an exchange is paid at: more than
		// the relays of its way let pass down it at once, which is half a
		// million bytes, forty-one such messages. So however many steps
		// the relay's own node keeps along a way, some of these fall
		// further down it, at a relay that tells nobody: and what a way
		// bears is not to be had by making more room at its end alone.
		// Each payer, hearing nothing, gives its message again every so
		// often (RESEND) for as long as a payer waits on a relay (WAIT):
		// and each message comes to the wallet in that while, or its payer
		// is told that it is not passed on.
		use crate::online::{RESEND, WAIT};
		use crate::sealed::sealed_id;
		const PAYERS: u64 = 56;
		const APART: u64 = 100;
		let (mut net, point, _, announce) = reached();
		let slates = slates_for(&announce, PAYERS);
		let step = (way::SIZES[1] + crate::onion::SEAL) as u64;
		assert!(slates[0].len() + 8 <= way::SIZES[1] && PAYERS * step > way::DEFAULT_BURST);
		// (Each down a way of its own, which the relay holds all the
		// while; seven begin in each tenth of a second.)
		let payer = |count: u64| ((at(10), 1000 + count), Some([count as u8 + 1; 32]));
		let begins = |count: u64| T + 3000 + count / 7 * APART;
		for count in 0..PAYERS {
			let node = net.nodes.get_mut(&point.1).unwrap();
			node.routed.relayed.hold_blank(payer(count).0, T + 3000);
		}
		let mut told = vec![false; slates.len()];
		let mut now = T + 3000;
		while now < begins(PAYERS) + WAIT {
			all_look(&mut net, point, now);
			let there = came_to_wallet(&net);
			for (count, sealed) in slates.iter().enumerate() {
				let since = now.checked_sub(begins(count as u64));
				let due = since.is_some_and(|since| since < WAIT && since % RESEND == 0);
				if due && !told[count] && !there.contains(&sealed_id(sealed)) {
					told[count] = given_down(&mut net, point, payer(count as u64), sealed, now);
				}
			}
			now += APART;
		}
		let there = came_to_wallet(&net);
		assert!(there.contains(&sealed_id(&slates[0])));
		let lost = |(count, sealed): &(usize, &Vec<u8>)| {
			!told[*count] && !there.contains(&sealed_id(sealed))
		};
		let lost = slates.iter().enumerate().filter(lost).count();
		assert_eq!(
			lost, 0,
			"{} of {} messages given within a second never came to the wallet, though given again until the payer gave the relay up: and nothing was said of them",
			lost, PAYERS
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_offered_by_many_each_message_comes_or_whoever_offered_it_is_told() {
		// A wallet that is reached by a way is paid by forty in four
		// seconds, each a node that offers its message to the relay from
		// its own address: as a node does that takes the network to be in
		// init mode yet, and as the relay takes of any. The relay asks for
		// each, has it, and passes it down the wallet's way. Each payer,
		// hearing nothing, offers its message again every so often (RESEND)
		// for as long as a payer waits on a relay (WAIT): and each message
		// comes to the wallet in that while, or whoever offered it is told
		// that it is not passed on. None is let fall with nothing said, and
		// held to be on its way all the same, so that to offer it again
		// does nothing: no more than of one that is given down a way.
		use crate::online::{RESEND, WAIT};
		use crate::relay::Notice;
		use crate::sealed::sealed_id;
		use crate::sync::Object;
		const PAYERS: u64 = 40;
		const APART: u64 = 100;
		let (mut net, point, to, announce) = reached();
		// (What the relay would send to an address is not sent by this
		// network of ways: it is looked at here, and let be.)
		net.lenient = true;
		let slates = slates_for(&announce, PAYERS);
		let payer = |count: usize| SocketAddr::from(([10, 0, 1, count as u8], 3737));
		let begun = T + 3000;
		let mut told = vec![false; slates.len()];
		let mut now = begun;
		while now < begun + PAYERS * APART + WAIT {
			all_look(&mut net, point, now);
			let there = came_to_wallet(&net);
			for (count, sealed) in slates.iter().enumerate() {
				let since = now.checked_sub(begun + count as u64 * APART);
				let due = since.is_some_and(|since| since < WAIT && since % RESEND == 0);
				let id = sealed_id(sealed);
				if !due || told[count] || there.contains(&id) {
					continue;
				}
				let from = payer(count);
				let node = net.nodes.get_mut(&point.1).unwrap();
				let relay = node.relay.as_mut().unwrap();
				let offered = relay.offered(from, (to, id, sealed.len() as u32), now);
				// (Asked for, it is sent: and what comes of that is done.)
				let acts = match offered {
					Some(Act::Fetch(of, Object::Sealed, asked)) if of == from && asked == id => {
						relay.came(from, &id, sealed.clone(), now)
					}
					other => other.into_iter().collect(),
				};
				let refused = |act: &Act| {
					matches!(act, Act::Notice(of, about, Notice::Refused | Notice::Offline)
						if *of == from && *about == id)
				};
				told[count] = acts.iter().any(refused);
				let (moved, _) = node.routed.down(acts, now);
				net.run(point.1, moved, now);
			}
			now += APART;
		}
		let there = came_to_wallet(&net);
		// (The first, offered with the way empty, came.)
		assert!(there.contains(&sealed_id(&slates[0])));
		let lost = |(count, sealed): &(usize, &Vec<u8>)| {
			!told[*count] && !there.contains(&sealed_id(sealed))
		};
		let lost = slates.iter().enumerate().filter(lost).count();
		assert_eq!(
			lost, 0,
			"{} of {} messages offered from addresses never came to the wallet, though offered again until the payer gave the relay up: and nothing was said of them",
			lost, PAYERS
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_junk_given_for_a_wallet_keeps_no_payer_from_it_down_its_way() {
		// Whoever knows a wallet's id gives its relay messages for it that
		// it cannot open, ten a second, down five ways of their own: two a
		// second down each, which any way bears. They are passed down the
		// wallet's way as any are, and take what room it has: what the
		// relay's node keeps along it, and what the relays of it let pass.
		// One who would pay the wallet gives a true message meanwhile, and
		// gives it again every so often (RESEND) for as long as a payer
		// waits on a relay (WAIT): it comes to the wallet in that while.
		// The room of a wallet's way is not theirs to fill who give the
		// most, no more than what the relay keeps for the wallet is: else
		// the wallet is paid by nobody at that relay, nor at the next,
		// where the same is done.
		use crate::online::{RESEND, WAIT};
		use crate::sealed::sealed_id;
		const WAYS: u64 = 5;
		const APART: u64 = 100;
		let (mut net, point, _, announce) = reached();
		let slates = slates_for(&announce, 3);
		// (Its last bytes changed, a message is not opened by the wallet.)
		let junk = |count: u64| {
			let mut bytes = slates[2].clone();
			let end = bytes.len() - 8;
			bytes[end..].copy_from_slice(&count.to_le_bytes());
			bytes
		};
		let (first, payer) = ((at(10), 1000), (at(10), 1001));
		let ways = [first, payer].into_iter();
		for way in ways.chain((0..WAYS).map(|way| (at(10), 2000 + way))) {
			let node = net.nodes.get_mut(&point.1).unwrap();
			node.routed.relayed.hold_blank(way, T + 2500);
		}
		// (One given before any junk comes: the wallet is reached, and
		// opens what these payers seal.)
		given_down(
			&mut net,
			point,
			(first, Some([1; 32])),
			&slates[0],
			T + 2500,
		);
		assert!(came_to_wallet(&net).contains(&sealed_id(&slates[0])));
		let (begun, pays) = (T + 3000, T + 3000 + 15_000);
		let (mut junked, mut now) = (0, begun);
		while now < pays + WAIT {
			all_look(&mut net, point, now);
			let way = (at(10), 2000 + junked % WAYS);
			given_down(&mut net, point, (way, None), &junk(junked), now);
			junked += 1;
			let due = now >= pays && (now - pays) % RESEND == 0;
			if due && !came_to_wallet(&net).contains(&sealed_id(&slates[1])) {
				given_down(&mut net, point, (payer, Some([2; 32])), &slates[1], now);
			}
			now += APART;
		}
		assert!(
			came_to_wallet(&net).contains(&sealed_id(&slates[1])),
			"a true message, given again for {} seconds, never came to the wallet: {} that it cannot open were given for it meanwhile, down {} ways",
			WAIT / 1000,
			junked,
			WAYS
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_answers_said_to_be_passed_on_went_down_the_payers_way() {
		// One pays a wallet thirty-six times in a quarter of a minute, as
		// one that pays a shop for many does, each message down the one
		// way that it has to that relay for that wallet. The wallet takes
		// each as it comes, and, having been busy the while, answers them
		// all within a moment: each answer given to the relay along the
		// wallet's way, and given again every so often (RESEND) until the
		// relay says what became of it, and no more after. Of each answer
		// that the wallet is told was passed on, the answer went down the
		// payer's way, then or later: none is let fall there, for what the
		// way keeps, with the wallet told that it was passed on all the
		// same. (The payer, told that its message was passed on, waits
		// five minutes on the answer, and is given it by nobody.)
		use crate::online::{RESEND, WAIT};
		use crate::relay::Notice;
		use crate::sealed::{ANSWER_OVERHEAD, sealed_answers, sealed_id};
		const PAID: u64 = 36;
		const APART: u64 = 400;
		let (mut net, point, to, announce) = reached();
		let slates = slates_for(&announce, PAID);
		let payer = (at(10), 1000);
		let begun = T + 3000;
		let node = net.nodes.get_mut(&point.1).unwrap();
		node.routed.relayed.hold_blank(payer, begun);
		let wallet = match node.relay.as_ref().unwrap().session(&to).unwrap().at {
			Where::Way(before, circuit) => (before, circuit),
			Where::Addr(_) => panic!("held at an address"),
		};
		// The messages, one every four tenths of a second: each comes.
		let mut now = begun;
		while now < begun + PAID * APART + 1000 {
			all_look(&mut net, point, now);
			let count = (now - begun) / APART;
			if (now - begun).is_multiple_of(APART) && count < PAID {
				let claim = Some([count as u8 + 1; 32]);
				given_down(
					&mut net,
					point,
					(payer, claim),
					&slates[count as usize],
					now,
				);
			}
			now += 100;
		}
		assert_eq!(came_to_wallet(&net).len() as u64, PAID);
		// (An answer, as the relay knows one: by its first byte, and by
		// the message that it answers. What it says is nothing to the
		// relay.)
		let answer = |count: usize| {
			let mut bytes = vec![count as u8; ANSWER_OVERHEAD + 200];
			bytes[0] = 1;
			bytes[1..33].copy_from_slice(&sealed_id(&slates[count]));
			bytes
		};
		assert_eq!(sealed_answers(&answer(0)), Some(sealed_id(&slates[0])));
		// The answers, all at once: and again until something is said of
		// each.
		let (answered, mut heard) = (now, vec![None; slates.len()]);
		while now < answered + WAIT {
			all_look(&mut net, point, now);
			for (count, heard) in heard.iter_mut().enumerate() {
				if heard.is_some() || !(now - answered).is_multiple_of(RESEND) {
					continue;
				}
				let bytes = answer(count);
				let id = sealed_id(&bytes);
				let node = net.nodes.get_mut(&point.1).unwrap();
				let acts = node.relay.as_mut().unwrap().give(wallet, bytes, now);
				let noticed = |act: &Act| match act {
					Act::Say(down, said)
						if *down == wallet && said[0] == way::NOTICE && said[1..33] == id =>
					{
						Notice::of(said[33])
					}
					_ => None,
				};
				*heard = acts.iter().find_map(noticed);
				let (moved, _) = node.routed.down(acts, now);
				net.run(point.1, moved, now);
			}
			now += 100;
		}
		let passed = |heard: &&Option<Notice>| **heard == Some(Notice::Passed);
		let passed = heard.iter().filter(passed).count();
		// (Nothing else that is long goes down the payer's way: each long
		// step along it, by its first part, is an answer.)
		let answer_down = |(from, to, step): &&(SocketAddr, SocketAddr, Step)| {
			let along = *from == point.1 && (*to, step.circuit) == payer;
			along && step.kind == way::BACK | super::PART && step.bytes[0] == 0
		};
		let went = net.given.iter().filter(answer_down).count();
		assert!(
			passed <= went,
			"the wallet was told of {} answers that they were passed on, and {} went down the payer's way",
			passed,
			went
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_payer_whose_way_goes_nowhere_any_more_has_its_answer_all_the_same() {
		// A wallet pays another by ways, and is told that its message was
		// passed on. Then the way that it sent by goes nowhere any more:
		// its first relay lets go of it, as one that began anew has, and
		// nobody is told. The paid wallet answers within the second, as it
		// does: the relay passes the answer down the way that the message
		// came by, which is all that it knows of, and tells the wallet
		// that it was passed on. The payer has its answer all the same,
		// within a minute, by whatever way: it is not left to wait five
		// minutes on an answer that was let fall half way, with the relay
		// keeping nothing of it, the paid wallet told that all is well,
		// and the payer saying nothing along a way that it does not know
		// to be gone.
		let mut net = Net::new();
		let (payer, paid) = (at(10), at(20));
		let point = net.relays[2];
		net.tick(paid, &[point], T + 1000);
		net.tick(paid, &[point], T + 2000);
		let to = net.nodes[&paid].online.id();
		let slate = Slate::begun([7; 16], (5, 1), [2; 32], b"", b"");
		let pays = net.nodes.get_mut(&payer).unwrap();
		let nodes = vec![point.1];
		(pays.online)
			.pay((to, false), slate.clone(), nodes, T + 3000)
			.unwrap();
		net.tick(payer, &[], T + 3000);
		net.tick(payer, &[], T + 3100);
		let asked = net.events.iter().find_map(|(at_, event)| match event {
			Event::Asked(asked) if *at_ == paid => Some(asked.clone()),
			_ => None,
		});
		let asked = asked.expect("the slate came to the paid wallet");
		let passed = |(at_, event): &(SocketAddr, Event)| {
			*at_ == payer && matches!(event, Event::Passed(..))
		};
		assert!(net.events.iter().any(passed));
		// The first relay of the payer's way lets go of it, and tells no
		// one.
		let sends = |way: &&Way| way.purpose == Purpose::Send;
		let sent_by = net.nodes[&payer].routed.ways.iter().find(sends);
		let (first, circuit) = sent_by.map(|way| (way.first(), way.circuit())).unwrap();
		let relay = net.nodes.get_mut(&first).unwrap();
		assert!(relay.routed.relayed.close(payer, circuit).is_some());
		// The paid wallet answers, down its way.
		let receipt = crate::proofs::Receipt {
			key: vec![0; crate::slhdsa::PK_LEN],
			signature: vec![0; crate::slhdsa::SIG_LEN],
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
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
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
		// A minute, with every node looking to what it keeps twice a
		// second. (A way that is begun anew is begun with other random
		// bytes than the first was, as a node's are.)
		net.lenient = true;
		let answered = |net: &Net| {
			let answered = |(at_, event): &(SocketAddr, Event)| {
				*at_ == payer && matches!(event, Event::Answered(slate, _) if *slate == answer)
			};
			net.events.iter().any(answered)
		};
		let mut now = T + 4000;
		while now < T + 4000 + 60_000 && !answered(&net) {
			now += 500;
			all_look(&mut net, point, now);
			net.tick(payer, &[], now);
		}
		assert!(
			answered(&net),
			"the payer has no answer a minute after the paid wallet gave it: its way went nowhere, and the answer was passed down it and kept by nobody"
		);
	}

	/// Over how long, of the nodes' time, the fuzz test gives them what
	/// it gives: in milliseconds.
	const FUZZ_SPAN: u64 = 600_000;

	/// How long a wallet may be in being reached again, once the way
	/// that it was reached by is gone, in milliseconds.
	const AGAIN: u64 = 120_000;

	#[test]
	fn routed_ways_fuzz() {
		// Two wallets and five relays, with ways open between them and a
		// payment that has gone by them: and then a great many things
		// that no node that keeps to the rules does, given to them as
		// from their neighbours, on the ways that are open. Every step
		// that went from one node to another is given again, with its
		// bytes changed, its kind another, its count behind or ahead, on
		// another way, or as from another neighbour; and what was said
		// at a point, and from a point to a wallet, is said again
		// changed, on ways that there are and ways that there are not.
		// (What comes whole so, past the keys of the way, is what a
		// neighbour that is a relay, or a point, may give at will.)
		//
		// None of it brings a node to a stop. And when it is over, a
		// wallet pays the other by ways as before: what was given did
		// not leave the nodes unable to.
		let mut net = Net::new();
		let (payer, paid) = (at(10), at(20));
		let point = net.relays[2];
		// All look to what they have, as each node does as time goes by:
		// the relays letting go of what is old.
		let look = |net: &mut Net, now: u64| {
			for relay in net.relays.clone() {
				net.tick(relay.1, &[], now);
			}
			net.tick(paid, &[point], now);
			net.tick(payer, &[], now);
		};
		let pays = |net: &mut Net, session: u8, mut now: u64| -> Option<u64> {
			let to = net.nodes[&paid].online.id();
			let slate = Slate::begun([session; 16], (5, 1), [2; 32], b"", b"");
			let online = &mut net.nodes.get_mut(&payer).unwrap().online;
			online
				.pay((to, false), slate.clone(), vec![point.1], now)
				.ok()?;
			for _ in 0..600 {
				look(net, now);
				let came = |(at_, event): &(SocketAddr, Event)| {
					*at_ == paid && matches!(event, Event::Asked(asked) if asked.slate == slate)
				};
				if net.events.iter().any(came) {
					return Some(now);
				}
				now += 1000;
			}
			None
		};
		let began = pays(&mut net, 7, T + 1000).expect("paid, before anything");
		// What went between the nodes, each thing with where it went: a
		// number before its bytes says which it is, so that what is
		// changed is given where it went, or, the number changed, where
		// another thing went.
		let mut went: Vec<(SocketAddr, Moved)> = Vec::new();
		for (from, to, step) in &net.given {
			let step = Step {
				to: *from,
				..step.clone()
			};
			went.push((*to, Moved::Send(Sent::Whole(step))));
		}
		went.extend(net.said.iter().cloned());
		assert!(went.iter().any(|went| matches!(went.1, Moved::Point(..))));
		assert!(went.iter().any(|went| matches!(went.1, Moved::Wallet(..))));
		let bytes_of = |moved: &Moved| match moved {
			Moved::Send(Sent::Whole(step)) => step.bytes.clone(),
			Moved::Point(_, said) | Moved::Wallet(_, _, said) => said.clone(),
			Moved::Send(Sent::Told { .. }) => Vec::new(),
		};
		let samples: Vec<Vec<u8>> = (went.iter().enumerate())
			.map(|(number, went)| [&(number as u16).to_le_bytes()[..], &bytes_of(&went.1)].concat())
			.collect();
		let nodes: Vec<SocketAddr> = [1u8, 2, 3, 4, 5, 10, 20].into_iter().map(at).collect();
		let (net, now) = (std::cell::RefCell::new(net), std::cell::Cell::new(began));
		crate::testing::fuzz_decoder("ways", &samples, 4_000, |tried| {
			// (What else is changed goes by what the bytes are: so that
			// it is the same, when the same are tried again.)
			let of = crate::blake3::hash(tried);
			let of = u64::from_le_bytes(of[..8].try_into().expect("eight bytes"));
			let (mut net, mut chance) = (net.borrow_mut(), crate::testing::Tries(of | 1));
			let number = tried
				.get(..2)
				.map_or(0, |number| u16::from_le_bytes([number[0], number[1]]));
			let (here, moved) = &went[usize::from(number) % went.len()];
			let bytes = tried.get(2..).unwrap_or_default().to_vec();
			let mut here = *here;
			// Now and then at another node, or of another way.
			if chance.under(8) == 0 {
				here = nodes[chance.under(nodes.len())];
			}
			let other = |chance: &mut crate::testing::Tries, was: u64| match chance.under(6) {
				0 => chance.next(),
				1 => was.wrapping_add(1),
				2 => was.wrapping_sub(1),
				_ => was,
			};
			let given = match moved {
				Moved::Send(Sent::Whole(step)) => {
					let from = match chance.under(8) {
						0 => nodes[chance.under(nodes.len())],
						_ => step.to,
					};
					let kind = match chance.under(6) {
						0 => chance.next() as u8,
						1 => step.kind ^ (1 << chance.under(8)),
						_ => step.kind,
					};
					Moved::Send(Sent::Whole(Step {
						to: from,
						circuit: other(&mut chance, step.circuit),
						kind,
						count: other(&mut chance, step.count),
						bytes,
					}))
				}
				Moved::Point(way, _) => Moved::Point((way.0, other(&mut chance, way.1)), bytes),
				Moved::Wallet(purpose, point, _) => {
					let point = match chance.under(8) {
						0 => nodes[chance.under(nodes.len())],
						_ => *point,
					};
					Moved::Wallet(*purpose, point, bytes)
				}
				Moved::Send(Sent::Told { .. }) => return Some(None),
			};
			// (What is said at a point is said at a relay, and to a
			// wallet at a node that has one: as all have.)
			if matches!(given, Moved::Point(..)) && net.nodes[&here].relay.is_none() {
				return Some(None);
			}
			// (Some time goes by with each: but no more in all than the
			// keys and the announcements of the nodes here are good for,
			// however many are tried. Past that, the nodes would be
			// unable to open a way for no fault of what they were given.)
			if now.get() - began < FUZZ_SPAN {
				now.set(now.get() + chance.next() % 50);
			}
			net.given_by_any(here, given, now.get());
			// And the wallets look to their ways, as they do.
			if chance.under(40) == 0 {
				net.tick(paid, &[point], now.get());
				net.tick(payer, &[], now.get());
			}
			Some(None)
		});
		// The way that the wallet is reached by may be gone, a relay on
		// it having been given what closes it, as a relay that is on a
		// way may close it: the wallet has another before long, and is
		// reached again where it was.
		let mut net = net.into_inner();
		//
		// Reached is: the relay holds the wallet's last announcement, at
		// the end of a way that it has yet; that way is the wallet's own,
		// open, as the relay before the end says; and the wallet was told
		// along it that it is held there. (Not that something is held of
		// the wallet's, and that the wallet has a way: what is held may be
		// at the end of a way that the wallet gave up, to be let go before
		// a payment comes.)
		let id = net.nodes[&paid].online.id();
		let reached = |net: &Net| {
			let (node, at_point) = (&net.nodes[&paid], &net.nodes[&point.1]);
			let relay = at_point.relay.as_ref().unwrap();
			let seq = node.online.seq();
			let Some(Where::Way(before, circuit)) = (relay.session(&id))
				.filter(|session| session.seq == seq)
				.map(|session| session.at)
			else {
				return false;
			};
			let open = |way: &&Way| {
				let relays = way.relays();
				let before_end = relays.len().checked_sub(2).map(|at| relays[at].1);
				way.purpose == Purpose::Session
					&& way.end().1 == point.1
					&& way.ready()
					&& !way.keying()
					&& before_end == Some(before)
			};
			let told = (node.online.point(&point.1, &id)).is_some_and(|told| told.held == seq);
			at_point.routed.holds(&(before, circuit))
				&& node.routed.ways.iter().any(|way| open(&way))
				&& told
		};
		let mut now = now.get();
		let till = now + AGAIN;
		while !reached(&net) && now < till {
			now += 1000;
			look(&mut net, now);
		}
		assert!(reached(&net), "the wallet is not reached again");
		// And the wallet pays again, as it did.
		net.events.clear();
		let after = pays(&mut net, 8, now + 1000);
		let told: Vec<String> = (net.events.iter())
			.map(|(at_, event)| match event {
				Event::Failed(_, _, why) => format!("{}: failed: {}", at_, why),
				Event::Asked(..) => format!("{}: asked", at_),
				Event::Passed(..) => format!("{}: passed", at_),
				other => format!("{}: {:.60}", at_, format!("{:?}", other)),
			})
			.collect();
		assert!(after.is_some(), "no payment came, after: {:?}", told);
	}

	#[test]
	fn routed_spares() {
		// A wallet keeps two spare ways, each through two relays and not
		// the same two, and each says now and then that it is there. When
		// it pays, a spare goes on to the node that the other wallet is
		// reached at, at once: nothing is opened anew from the wallet, and
		// another spare is opened in its stead.
		let mut net = Net::new();
		net.spares = true;
		let (payer, paid) = (at(10), at(20));
		net.tick(payer, &[], T + 1000);
		net.tick(payer, &[], T + 1500);
		let spares = net.nodes[&payer].routed.paths(Purpose::Spare);
		assert_eq!(spares.len(), 2);
		assert!(
			spares
				.iter()
				.all(|path| path.len() == 2 && path[0] != path[1])
		);
		assert!(!spares[0].iter().all(|relay| spares[1].contains(relay)));
		let ends = net.nodes[&payer].routed.ends(Purpose::Spare);
		assert!(ends.iter().all(|end| end.1), "{:?}", ends);
		// Each said that it is there, and was answered: its last relay
		// has the keys.
		let ways = &net.nodes[&payer].routed.ways;
		assert!(ways.iter().all(|way| way.spare()));
		// No more of them, and nothing said again before it is time.
		net.given.clear();
		net.tick(payer, &[], T + 2000);
		assert_eq!(net.nodes[&payer].routed.paths(Purpose::Spare), spares);
		assert!(!net.given.iter().any(|given| given.0 == payer));
		net.tick(payer, &[], T + 1500 + super::SPARE_SAYS);
		let said: Vec<_> = (net.given.iter().filter(|given| given.0 == payer)).collect();
		assert_eq!(said.len(), 2);
		assert!(said.iter().all(|given| given.2.kind == way::FORWARD));
		// The other wallet is reached at a relay that the first spare does
		// not pass through, and at one that it does: the wallet that pays
		// goes to the first of those.
		let off = |relay: &&Listed| !spares[0].contains(&relay.1);
		let point = *net.relays.iter().find(off).unwrap();
		net.tick(paid, &[point], T + 40_000);
		net.tick(paid, &[point], T + 41_000);
		let on = |relay: &&Listed| spares.iter().all(|spare| spare.contains(&relay.1));
		let on = net.relays.iter().find(on).map(|relay| relay.1);
		println!("a relay that both spares pass through: {:?}", on);
		if let Some(on) = on {
			let mut points = vec![on, point.1];
			net.nodes[&payer].routed.prefer(&mut points);
			assert_eq!(points, [point.1, on]);
		}
		let mut points = vec![point.1, spares[0][0]];
		net.nodes[&payer].routed.prefer(&mut points);
		assert_eq!(points[0], point.1);
		let to = net.nodes[&paid].online.id();
		let slate = Slate::begun([7; 16], (5, 1), [2; 32], b"", b"");
		let node = net.nodes.get_mut(&payer).unwrap();
		(node.online)
			.pay((to, false), slate.clone(), vec![point.1], T + 42_000)
			.unwrap();
		net.given.clear();
		net.events.clear();
		net.tick(payer, &[], T + 42_000);
		let passed = (net.events.iter())
			.any(|(at_, event)| *at_ == payer && matches!(event, Event::Passed(..)));
		assert!(passed, "{:?}", net.events);
		let asked = (net.events.iter())
			.any(|(at_, event)| *at_ == paid && matches!(event, Event::Asked(..)));
		assert!(asked);
		// It went by a spare that was open: the wallet opened nothing in
		// that look but the spare that is in its stead.
		let sent = net.nodes[&payer].routed.paths(Purpose::Send);
		assert_eq!(sent.len(), 1);
		assert_eq!(sent[0][2], point.1);
		assert!(spares.contains(&sent[0][..2].to_vec()));
		let opened = |given: &&(SocketAddr, SocketAddr, Step)| {
			let first = given.2.kind == way::OPEN | super::PART && given.2.bytes[0] == 0;
			given.0 == payer && first
		};
		assert_eq!(net.given.iter().filter(opened).count(), 0);
		net.tick(payer, &[], T + 42_500);
		assert_eq!(net.given.iter().filter(opened).count(), 1);
		let again = net.nodes[&payer].routed.paths(Purpose::Spare);
		assert_eq!(again.len(), 2);
		// Another wallet paid at the same node goes by another way: a
		// way is for one wallet.
		let node = net.nodes.get_mut(&payer).unwrap();
		let other = Slate::begun([8; 16], (5, 1), [2; 32], b"", b"");
		(node.online)
			.pay(([77; 32], false), other, vec![point.1], T + 43_000)
			.unwrap();
		net.tick(payer, &[], T + 43_000);
		net.tick(payer, &[], T + 43_500);
		let sent = net.nodes[&payer].routed.paths(Purpose::Send);
		assert_eq!(sent.len(), 2);
		assert!(sent.iter().all(|path| path[2] == point.1));
		// A node that keeps none lets its spares go.
		net.spares = false;
		net.tick(payer, &[], T + 44_000);
		assert!(net.nodes[&payer].routed.paths(Purpose::Spare).is_empty());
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
		let owner = slhdsa::keygen(&[30; 32]);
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
			handshakes: None,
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
			spares: false,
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

	#[test]
	fn routed_session_way_not_to_point_alone() {
		// Five relays are listed, and the wallet's node has of them one
		// peer as yet: the node that it is reached at, as when that one
		// answered first. No way is opened to it straight, which would
		// give it where the wallet is with its id: the way waits for
		// another relay to go by, or goes by two, as a way does.
		let net = Net::new();
		let relays = net.relays.clone();
		let point = relays[0];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let plan = Plan {
			relays: &relays,
			sessions: &[point],
			peers: &[point.1],
			own: None,
			spares: false,
		};
		let mut routed = Routed::new(10 << 32);
		routed.keep(&plan, &mut ctx, T);
		let paths = routed.paths(Purpose::Session);
		assert!(
			paths.iter().all(|path| path.len() >= 2),
			"a way straight to the node the wallet is reached at: {:?}",
			paths
		);
	}

	#[test]
	fn routed_ways_wait_for_a_relay_peer_told_once() {
		// The wallet's node has as a peer only the relay that it is reached
		// at: its way waits for another to be a peer. That is told once, as
		// it begins to wait, and not each time the ways are looked to; and
		// again once it waits anew, after it did not.
		let net = Net::new();
		let relays = net.relays.clone();
		let point = relays[0];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let all: Vec<SocketAddr> = relays.iter().map(|relay| relay.1).collect();
		let (alone, sessions) = ([point.1], [point]);
		fn plan<'a>(
			relays: &'a [Listed],
			sessions: &'a [Listed],
			peers: &'a [SocketAddr],
		) -> Plan<'a> {
			Plan {
				relays,
				sessions,
				peers,
				own: None,
				spares: false,
			}
		}
		let plan = |peers| plan(&relays, &sessions, peers);
		let mut routed = Routed::new(10 << 32);
		routed.keep(&plan(&alone[..]), &mut ctx, T);
		assert_eq!(routed.unpeered(), Some(relays.len() - 1));
		routed.keep(&plan(&alone[..]), &mut ctx, T + 1000);
		assert_eq!(routed.unpeered(), None);
		routed.keep(&plan(&all[..]), &mut ctx, T + 2000);
		assert_eq!(routed.unpeered(), None);
		assert_eq!(routed.paths(Purpose::Session).len(), 1);
		// (The way gone, and the peers with it.)
		routed.ways.clear();
		routed.keep(&plan(&alone[..]), &mut ctx, T + 3000);
		assert_eq!(routed.unpeered(), Some(relays.len() - 1));
	}

	#[test]
	fn routed_send_way_not_to_point_alone() {
		// The same, of a way that the wallet sends by: it asks after a
		// wallet at the one relay that is its node's peer as yet, and
		// has no spare to go on. No way is opened to that relay straight,
		// which would give it where the asker is, and whom it asks after.
		let net = Net::new();
		let relays = net.relays.clone();
		let point = relays[0];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let plan = Plan {
			relays: &relays,
			sessions: &[],
			peers: &[point.1],
			own: None,
			spares: false,
		};
		let mut routed = Routed::new(10 << 32);
		let asked = [&[way::ASK][..], &[7; 32]].concat();
		routed.say(Purpose::Send, point, asked, T);
		routed.keep(&plan, &mut ctx, T);
		let paths = routed.paths(Purpose::Send);
		assert!(
			paths.iter().all(|path| path.len() >= 2),
			"a way to send by straight to the node it is sent to: {:?}",
			paths
		);
	}

	#[test]
	fn routed_session_way_not_to_point_when_others_suspect() {
		// The wallet's node has two relays for peers: the node that it is
		// reached at, and one other. Its way goes by that other, which
		// does not answer: and when that one is held suspect, the other
		// relays listed being no peers, the way is not opened again to
		// the point straight. So that whoever makes the one other peer
		// not answer for a while is not given where the wallet is.
		let net = Net::new();
		let relays = net.relays.clone();
		let point = relays[0];
		let other = relays[1];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let plan = Plan {
			relays: &relays,
			sessions: &[point],
			peers: &[point.1, other.1],
			own: None,
			spares: false,
		};
		let mut routed = Routed::new(10 << 32);
		routed.keep(&plan, &mut ctx, T);
		let paths = routed.paths(Purpose::Session);
		assert_eq!(paths.len(), 1);
		assert_eq!(paths[0][0], other.1);
		// Nothing came back: the way goes nowhere, and another is begun.
		routed.keep(&plan, &mut ctx, T + way::OPENING);
		let paths = routed.paths(Purpose::Session);
		assert!(
			paths.iter().all(|path| path.len() >= 2),
			"a way straight to the node the wallet is reached at, its other peer suspect: {:?}",
			paths
		);
	}

	#[test]
	fn routed_session_way_not_begun_at_other_point() {
		// The wallet is reached at two relays, and its node has those two
		// for peers as yet. Its way to the one does not begin at the
		// other: that node knows the wallet by its id, at the end of its
		// own way, and is not to see where the wallet is (as a spare does
		// not begin there).
		let net = Net::new();
		let relays = net.relays.clone();
		let points = [relays[0], relays[1]];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let plan = Plan {
			relays: &relays,
			sessions: &points,
			peers: &[points[0].1, points[1].1],
			own: None,
			spares: false,
		};
		let mut routed = Routed::new(10 << 32);
		routed.keep(&plan, &mut ctx, T);
		let paths = routed.paths(Purpose::Session);
		let reached = |addr: &SocketAddr| points.iter().any(|point| point.1 == *addr);
		assert!(
			paths.iter().all(|path| !reached(&path[0])),
			"a way that begins at a node the wallet is reached at: {:?}",
			paths
		);
	}

	#[test]
	fn routed_spare_not_begun_at_point() {
		// The wallet keeps spares, and its node's one relay peer as yet is
		// the node that the wallet is reached at. No spare begins there:
		// that node knows the wallet by its id, and is not to see where
		// it is, while other relays are listed to wait for.
		let net = Net::new();
		let relays = net.relays.clone();
		let point = relays[0];
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		let plan = Plan {
			relays: &relays,
			sessions: &[point],
			peers: &[point.1],
			own: None,
			spares: true,
		};
		let mut routed = Routed::new(10 << 32);
		routed.keep(&plan, &mut ctx, T);
		let paths = routed.paths(Purpose::Spare);
		assert!(
			paths.iter().all(|path| path[0] != point.1),
			"a spare that begins at the node the wallet is reached at: {:?}",
			paths
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn routed_first_relay_not_told_by_the_opening_where_its_way_ends() {
		// The wallet is reached at one relay of five, and its node has two
		// of them for peers as yet: that one, and one other, which is so
		// the first of every way to it. The way is begun anew a few times,
		// as it is when it goes nowhere, or the first relay lets it fall.
		// The first relay knows the list, itself, and the relay that it is
		// told to go on to: and it has the opening that it was sent, with
		// its 32 bytes of chance, which anyone between the two has too. It
		// takes those bytes for what the relays of the way were drawn by,
		// tries each other relay as the way's end, and keeps those with
		// which the second relay would have been drawn so. What it is left
		// with, after all the ways, is not the node that the wallet is
		// reached at, alone: or the relay that sees where the wallet's node
		// is knows where the wallet is reached too, which is said of each
		// wallet to whoever asks after it, and so whose the node is.
		let net = Net::new();
		let relays = net.relays.clone();
		let (first, point) = (relays[0], relays[2]);
		let listed = |addr: &SocketAddr| relays.iter().any(|relay| relay.1 == *addr);
		let ek = crate::mlkem::EK_LEN;
		let mut left: Vec<SocketAddr> = relays.iter().map(|relay| relay.1).collect();
		for run in 0..24u64 {
			let mut random = chance_after(run * 1000);
			let mut ctx = Ctx {
				handshakes: None,
				listed: &listed,
				chance: &mut random,
			};
			let plan = Plan {
				relays: &relays,
				sessions: &[point],
				peers: &[point.1, first.1],
				own: None,
				spares: false,
			};
			let mut routed = Routed::new(10 << 32);
			routed.keep(&plan, &mut ctx, T);
			let paths = routed.paths(Purpose::Session);
			assert_eq!(paths.len(), 1);
			assert_eq!(
				(paths[0].len(), paths[0][0], paths[0][2]),
				(3, first.1, point.1)
			);
			let second = paths[0][1];
			// What the first relay was sent: the opening.
			let opening = |leaving: &&super::Leaving| leaving.step.kind == way::OPEN;
			let sent = routed.leaving.values().find(opening).expect("an opening");
			let hello = &sent.step.bytes;
			assert_eq!(
				(sent.step.to, hello.len()),
				(first.1, crate::onion::HELLO_LEN)
			);
			let drawn = u64::from_le_bytes(hello[ek + 8..ek + 16].try_into().unwrap()) as usize;
			// Each relay that the way may end at, by what the first knows:
			// kept, if the second is the one drawn of the others so.
			left.retain(|end| {
				let other = |relay: &&Listed| relay.1 != *end && relay.1 != first.1;
				let others: Vec<&Listed> = relays.iter().filter(other).collect();
				*end != first.1 && *end != second && others[drawn % others.len()].1 == second
			});
		}
		assert_ne!(
			left,
			[point.1],
			"the first relay of the wallet's ways found the node that the wallet is reached at, of five, by the chance of the openings that it was sent"
		);
	}

	/// The node of `routed` looks to its ways at `now`, having none, and
	/// none to open.
	fn kept(routed: &mut Routed, now: u64) -> Vec<Moved> {
		let plan = Plan {
			relays: &[],
			sessions: &[],
			peers: &[],
			own: None,
			spares: false,
		};
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		routed.keep(&plan, &mut ctx, now)
	}

	#[test]
	fn routed_gathering_each() {
		// No more steps of one neighbour are being put together than a
		// share of the whole: one that sends first parts and no more is
		// kept no more of, and another is. And nothing is kept of a step
		// of a way that is not here.
		let mut routed = Routed::new(1);
		// The first part, of two, of a step of the count `count`.
		let part = |count: u64| {
			let mut bytes = vec![0; super::PART_HEAD + super::PART_LEN];
			bytes[1] = 2;
			bytes[2..super::PART_HEAD].copy_from_slice(&count.to_le_bytes());
			bytes
		};
		let each = super::GATHERING_EACH;
		for count in 0..each as u64 {
			let of = (7, way::OPEN, count);
			assert_eq!(routed.gathered(at(1), of, &part(count), T), None);
		}
		assert_eq!(routed.gathering.len(), each);
		assert_eq!(
			routed.gathered(at(1), (7, way::OPEN, 999), &part(999), T),
			None
		);
		assert_eq!(routed.gathering.len(), each);
		assert_eq!(
			routed.gathered(at(2), (7, way::OPEN, 999), &part(999), T),
			None
		);
		assert_eq!(routed.gathering.len(), each + 1);
		// Of no way: nothing is kept, of a step that goes on, comes back,
		// or answers an opening. Of an opening, which is of no way yet,
		// it is.
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		for kind in [way::FORWARD, way::BACK, way::OPENED] {
			let step = (7, kind | super::PART, 1);
			assert!(routed.step(&mut ctx, at(3), step, part(1), T).is_empty());
			assert_eq!(routed.gathering.len(), each + 1, "{}", kind);
		}
		let step = (7, way::OPEN | super::PART, 1);
		assert!(routed.step(&mut ctx, at(3), step, part(1), T).is_empty());
		assert_eq!(routed.gathering.len(), each + 2);
		// What was begun and never ended is let go: and there is room.
		kept(&mut routed, T + super::GATHERED);
		assert!(routed.gathering.is_empty());
		assert_eq!(
			routed.gathered(at(1), (7, way::OPEN, 999), &part(999), T),
			None
		);
		assert_eq!(routed.gathering.len(), 1);
	}

	#[test]
	fn routed_coming_each() {
		// No more steps that one neighbour told of are being asked for
		// than a share of the whole: one that tells of what never comes is
		// asked for no more, and another is.
		let mut routed = Routed::new(1);
		for from in [1, 2] {
			routed.relayed.hold_blank((at(from), 7), T);
		}
		let hash = |count: u64| crate::blake3::hash(&count.to_le_bytes());
		let told = |routed: &mut Routed, from: u8, count: u64| {
			routed.told(at(from), (7, way::FORWARD, count), (hash(count), 2000), T)
		};
		// Not of a way that does not go through it from that neighbour,
		// nor of a kind of step that is never told of.
		let other = (hash(999), 2000);
		assert!(!routed.told(at(3), (7, way::FORWARD, 0), other, T));
		assert!(!routed.told(at(1), (8, way::FORWARD, 0), other, T));
		assert!(!routed.told(at(1), (7, 99, 0), other, T));
		let each = super::COMING_EACH as u64;
		for count in 0..each {
			assert!(told(&mut routed, 1, count), "{}", count);
		}
		assert!(!told(&mut routed, 1, each));
		assert!(told(&mut routed, 2, each));
		// One that is being asked for, told of again by the neighbour that
		// it is asked of, is asked for again, as one may have been refused
		// the asking ([`crate::sync::Sync::fetch_object`]): and so it is
		// not lost. Not of another neighbour.
		assert!(told(&mut routed, 1, 0));
		assert!(!told(&mut routed, 2, 0));
		// A neighbour of the same host, at another port, has the share of
		// the host: and its way, which has none, takes the place of the
		// oldest of the way that has the most, by turns. The way that has
		// the most has no more, of itself.
		let port = SocketAddr::new(at(1).ip(), 4747);
		routed.relayed.hold_blank((port, 7), T);
		let step = (7, way::FORWARD, 5000);
		assert!(routed.told(port, step, (hash(5000), 2000), T));
		let host = crate::serve::host(&at(1));
		assert_eq!(routed.coming_of.count(&host), each as usize);
		assert!(!told(&mut routed, 1, each + 1));
		// One that comes, though it is not what was told of, is asked for
		// no more: and there is room for another.
		assert_eq!(routed.fetched(at(1), &hash(1), b"other"), None);
		assert!(told(&mut routed, 1, each + 1));
		assert!(!told(&mut routed, 1, each + 2));
		// What did not come is let go: and there is room.
		kept(&mut routed, T + super::KEPT);
		assert!(routed.coming.is_empty() && routed.coming_of.is_empty());
		assert!(told(&mut routed, 1, each + 2));
	}

	#[test]
	fn routed_gathering_and_coming_a_few_neighbours_do_not_shut_another() {
		// A few neighbours that send first parts and no more, and tell of
		// what they never give, each within its share, do not keep the
		// step of another from coming. An opening is longer than a
		// datagram, and of no way yet: it is put together of its parts;
		// and one that lost a part is asked for when it is told of.
		let (mut here, mut there) = (Routed::new(1), Routed::new(2));
		let listed = |_: &SocketAddr| false;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: None,
			listed: &listed,
			chance: &mut random,
		};
		// The first part, of two, of an opening of the count `count`.
		let part = |count: u64| {
			let mut bytes = vec![0; super::PART_HEAD + super::PART_LEN];
			bytes[1] = 2;
			bytes[2..super::PART_HEAD].copy_from_slice(&count.to_le_bytes());
			bytes
		};
		// As few neighbours as have the whole between them, each at a host
		// of its own: eight, which one network may be.
		let few = (super::GATHERING / super::GATHERING_EACH) as u8;
		for host in 1..=few {
			for count in 0..super::GATHERING_EACH as u64 {
				let step = (7, way::OPEN | super::PART, count);
				there.step(&mut ctx, at(host), step, part(count), T);
			}
		}
		// Another neighbour sends an opening, as it is sent: in parts.
		let other = at(100);
		let opening = |count: u64| Step {
			to: at(200),
			circuit: 7,
			kind: way::OPEN,
			count,
			bytes: (0..crate::onion::HELLO_LEN)
				.map(|at| (at as u64 * 31 + count) as u8)
				.collect(),
		};
		let whole = opening(1);
		let mut came = Vec::new();
		for sent in here.carry(whole.clone(), T) {
			let part = match sent {
				Sent::Whole(part) if part.kind == way::OPEN | super::PART => part,
				other => panic!("{:?}", other),
			};
			came.extend(there.gathered(other, (7, way::OPEN, 1), &part.bytes, T + 1));
		}
		let together = came == std::slice::from_ref(&whole.bytes);
		// And as few hosts as have the whole between them tell of openings
		// that they never give: sixteen.
		let hash = |host: u8, count: u64| {
			crate::blake3::hash(&[&[host][..], &count.to_le_bytes()].concat())
		};
		let length = crate::onion::HELLO_LEN as u32;
		let few = (super::COMING / super::COMING_EACH) as u8;
		for host in 11..11 + few {
			for count in 0..super::COMING_EACH as u64 {
				let step = (7, way::OPEN, count);
				there.told(at(host), step, (hash(host, count), length), T);
			}
		}
		// The other tells of an opening that a part of was lost.
		let lost = crate::blake3::hash(&opening(2).bytes);
		let asked = there.told(other, (7, way::OPEN, 2), (lost, length), T + 1);
		assert!(
			together && asked,
			"an opening of another neighbour, put together of its parts: {}; asked for, told of: {}",
			together,
			asked
		);
	}

	#[test]
	fn routed_coming_one_opener_does_not_shut_the_other_ways_of_a_neighbour() {
		// What a neighbour tells of comes along the ways that go through
		// it, and each of those is of whoever opened it: who need be no
		// neighbour of this node, nor a peer of it at all. One that opens
		// a few ways through a relay, and sends along each as many long
		// steps as the relay keeps for a way, has the relay tell of them
		// all: and those that are not asked for yet, or that the relay let
		// go of to make room before they were, are being asked for of it
		// still. They are not to be all that is asked for of that relay:
		// the step of another's way through it is asked for all the same.
		let mut routed = Routed::new(1);
		let relay = at(1);
		let ways = (super::COMING_EACH / super::LEAVING_WAY) as u64;
		for circuit in 1..=ways + 1 {
			routed.relayed.hold_blank((relay, circuit), T);
		}
		let hash = |circuit: u64, count: u64| {
			crate::blake3::hash(&[circuit.to_le_bytes(), count.to_le_bytes()].concat())
		};
		// (Longer than goes at once: told of, and asked for.)
		let length = super::PUSHED as u32 + 1;
		for circuit in 1..=ways {
			for count in 0..super::LEAVING_WAY as u64 {
				let step = (circuit, way::FORWARD, count);
				routed.told(relay, step, (hash(circuit, count), length), T);
			}
		}
		let other = (ways + 1, way::FORWARD, 0);
		let asked = routed.told(relay, other, (hash(ways + 1, 0), length), T + 1);
		assert!(
			asked,
			"a step of another's way through the relay is not asked for, {} ways of one opener having all that is asked for of the relay",
			ways
		);
	}

	#[test]
	fn routed_gathering_many_neighbours_that_hold_one_each_do_not_shut_a_listed_relay() {
		// As many neighbours as steps are put together of at once, each
		// at a host of its own, send one first part each and no more: so
		// none of them holds more than another that comes would, and none
		// is the one to let go of anything for it. A relay of the list
		// carries the ways of everybody, and its steps are not to wait on
		// such: the opening that it sends, in its parts, is put together
		// and answered all the same.
		let (mut here, mut there) = (Routed::new(1), Routed::new(2));
		let relay = at(1);
		let keys = crate::onion::relay_of(2, T / 1000).1;
		let listed = |addr: &SocketAddr| *addr == relay;
		let mut random = chance();
		let mut ctx = Ctx {
			handshakes: Some(&keys),
			listed: &listed,
			chance: &mut random,
		};
		// The first part, of two, of an opening of the count `count`.
		let part = |count: u64| {
			let mut bytes = vec![0; super::PART_HEAD + super::PART_LEN];
			bytes[1] = 2;
			bytes[2..super::PART_HEAD].copy_from_slice(&count.to_le_bytes());
			bytes
		};
		// (Eight hosts of each network, as a node has peers of one.)
		for neighbour in 0..super::GATHERING {
			let host = [172, (neighbour / 8) as u8, 0, 1 + (neighbour % 8) as u8];
			let step = (7, way::OPEN | super::PART, neighbour as u64);
			let first = part(neighbour as u64);
			there.step(&mut ctx, SocketAddr::from((host, 3737)), step, first, T);
		}
		// The relay sends an opening, as it is sent: in parts.
		let opening = Step {
			to: at(2),
			circuit: 7,
			kind: way::OPEN,
			count: 2,
			bytes: crate::onion::Opening::new(&[9; 96], 0).hello().to_vec(),
		};
		let mut moved = Vec::new();
		for sent in here.carry(opening, T) {
			let part = match sent {
				Sent::Whole(part) if part.kind == way::OPEN | super::PART => part,
				other => panic!("{:?}", other),
			};
			let step = (part.circuit, part.kind, part.count);
			moved.extend(there.step(&mut ctx, relay, step, part.bytes, T + 1));
		}
		let answered = |moved: &Moved| match moved {
			Moved::Send(Sent::Whole(step)) => {
				step.to == relay && step.kind & !super::PART == way::OPENED
			}
			_ => false,
		};
		assert!(
			moved.iter().any(answered),
			"the opening of a listed relay is not answered, {} neighbours holding one first part each",
			super::GATHERING
		);
	}

	#[test]
	fn routed_leaving_each() {
		// No more is told of and kept for one neighbour, nor along one
		// way, than a share of the whole: in number, and in bytes. What
		// goes to another neighbour, or along another way, is kept.
		let mut routed = Routed::new(1);
		let step = |to: u8, circuit: u64, count: u64, len: usize| {
			let mut bytes = vec![to; len];
			bytes[..8].copy_from_slice(&circuit.to_le_bytes());
			bytes[8..16].copy_from_slice(&count.to_le_bytes());
			Step {
				to: at(to),
				circuit,
				kind: way::FORWARD,
				count,
				bytes,
			}
		};
		let short = way::STEPPED + 1;
		for count in 0..super::LEAVING_WAY as u64 {
			assert!(!routed.carry(step(2, 7, count, short), T).is_empty());
		}
		assert!(routed.carry(step(2, 7, 999, short), T).is_empty());
		assert!(!routed.carry(step(2, 8, 999, short), T).is_empty());
		// Along other ways to that neighbour, until as many are kept for
		// it as may be.
		let kept_of = |routed: &Routed, to: u8| routed.leaving_of.get(&at(to)).map(|of| of.0);
		for circuit in 100..200 {
			for count in 0..super::LEAVING_WAY as u64 {
				routed.carry(step(2, circuit, count, short), T);
			}
		}
		assert_eq!(kept_of(&routed, 2), Some(super::LEAVING_EACH));
		// Then another way's is kept all the same, as it holds less than
		// the ways that hold the most: one of whose lets go of its oldest
		// for it; and no more is kept for the neighbour than its share.
		assert!(!routed.carry(step(2, 999, 0, short), T).is_empty());
		assert_eq!(kept_of(&routed, 2), Some(super::LEAVING_EACH));
		assert!(!routed.carry(step(3, 999, 0, short), T).is_empty());
		// In bytes: the longest steps, each along a way of its own.
		let fits = super::LEAVING_BYTES_EACH / way::MAX_STEP;
		assert!(fits < super::LEAVING_EACH);
		for circuit in 0..fits as u64 {
			let long = step(4, circuit, 0, way::MAX_STEP);
			assert!(!routed.carry(long, T).is_empty(), "{}", circuit);
		}
		// (And another way's, which holds none, by turns: the neighbour's
		// share is no more for it.)
		let bytes_of = |routed: &Routed, to: u8| routed.leaving_of.get(&at(to)).map(|of| of.1);
		assert!(!routed.carry(step(4, 999, 0, way::MAX_STEP), T).is_empty());
		assert_eq!(bytes_of(&routed, 4), Some(fits * way::MAX_STEP));
		assert!(!routed.carry(step(5, 999, 0, way::MAX_STEP), T).is_empty());
		// Old, all is let go, and nothing is counted of it.
		kept(&mut routed, T + super::KEPT);
		assert!(routed.leaving.is_empty());
		assert!(routed.leaving_of.is_empty() && routed.leaving_way.is_empty());
		assert!(
			!routed
				.carry(step(2, 7, 999, short), T + super::KEPT)
				.is_empty()
		);
	}

	#[test]
	fn routed_leaving_released() {
		// A step that went at once is kept until a while after it is told
		// of, and no longer, if the neighbour does not ask for it: one
		// that it asks for, and one that did not go at once, are kept as
		// long as anything is.
		let mut routed = Routed::new(1);
		let step = |count: u64, len: usize| Step {
			to: at(2),
			circuit: 7,
			kind: way::FORWARD,
			count,
			bytes: vec![count as u8; len],
		};
		let (had, lost, long) = (step(1, 5000), step(2, 5000), step(3, super::PUSHED + 1));
		let lost_hash = crate::blake3::hash(&lost.bytes);
		for step in [had, lost, long] {
			assert!(!routed.carry(step, T).is_empty());
		}
		// Told of, all three: and the second is asked for.
		let told = T + super::TELL_AGAIN;
		assert_eq!(kept(&mut routed, told).len(), 3);
		assert!(routed.object(&at(2), &lost_hash).is_some());
		kept(&mut routed, told + super::PUSHED_KEPT - 1);
		assert_eq!(routed.leaving.len(), 3);
		kept(&mut routed, told + super::PUSHED_KEPT);
		assert_eq!(routed.leaving.len(), 2);
		assert!(routed.object(&at(2), &lost_hash).is_some());
		let bytes = 5000 + super::PUSHED + 1;
		assert_eq!(routed.leaving_bytes, bytes);
		assert_eq!(routed.leaving_of.get(&at(2)), Some(&(2, bytes)));
		assert_eq!(routed.leaving_way.get(&(at(2), 7)), Some(&2));
		kept(&mut routed, T + super::KEPT - 1);
		assert_eq!(routed.leaving.len(), 2);
		kept(&mut routed, T + super::KEPT);
		assert!(routed.leaving.is_empty());
	}

	#[test]
	fn routed_leaving_one_opener_does_not_shut_a_neighbour() {
		// One that opens many ways through this node, each going on to
		// the same neighbour, sends along each the longest step it may,
		// within what each way lets pass at once. What another way says
		// to that neighbour, in more than one datagram (that a wallet is
		// there, in twelve thousand bytes), is carried yet: the share of
		// the neighbour is not the opener's alone to fill.
		let mut routed = Routed::new(0);
		let step = |circuit: u64, len: usize| {
			let mut bytes = vec![2; len];
			bytes[..8].copy_from_slice(&circuit.to_le_bytes());
			Step {
				to: at(2),
				circuit,
				kind: way::FORWARD,
				count: 0,
				bytes,
			}
		};
		// Fewer ways than one host may open, each with one step within
		// what it lets pass at once.
		let fits = super::LEAVING_BYTES_EACH / way::MAX_STEP;
		assert!(fits < way::DEFAULT_EACH_HOST && way::MAX_STEP as u64 <= way::DEFAULT_BURST);
		for circuit in 0..fits as u64 {
			assert!(!routed.carry(step(circuit, way::MAX_STEP), T).is_empty());
		}
		// Another's way, to the same neighbour: what a wallet says that
		// it is there.
		let here = routed.carry(step(9999, way::SIZES[1] + crate::onion::SEAL), T);
		assert!(
			!here.is_empty(),
			"a step of another way to the neighbour is refused: {} bytes kept for it by one opener",
			routed.leaving_of.get(&at(2)).map_or(0, |of| of.1)
		);
	}

	/// A step to the neighbour at `to`, along the way `circuit` there, of
	/// the count `count` and `len` bytes: none the same as another.
	fn leaving_step(to: SocketAddr, circuit: u64, count: u64, len: usize) -> Step {
		let mut bytes = vec![2; len];
		bytes[..2].copy_from_slice(&to.port().to_le_bytes());
		bytes[2..10].copy_from_slice(&circuit.to_le_bytes());
		bytes[10..18].copy_from_slice(&count.to_le_bytes());
		Step {
			to,
			circuit,
			kind: way::FORWARD,
			count,
			bytes,
		}
	}

	#[test]
	fn routed_leaving_one_opener_does_not_shut_a_neighbour_by_count() {
		// One that opens a few ways through this node, each going on to
		// the same neighbour, sends along each as many short steps (of two
		// datagrams) as one way may have kept: half a megabyte in all, far
		// from the share of the neighbour in bytes. What another way says
		// to that neighbour, that a wallet is there, is carried yet: the
		// share of the neighbour in number is not the opener's alone to
		// fill, no more than its share in bytes.
		let mut routed = Routed::new(0);
		let ways = super::LEAVING_EACH / super::LEAVING_WAY;
		assert!(ways < way::DEFAULT_EACH_HOST);
		let short = way::STEPPED + 1;
		for circuit in 0..ways as u64 {
			for count in 0..super::LEAVING_WAY as u64 {
				let step = leaving_step(at(2), circuit, count, short);
				assert!(!routed.carry(step, T).is_empty());
			}
		}
		let here = leaving_step(at(2), 9999, 0, way::SIZES[1] + crate::onion::SEAL);
		let kept = routed.leaving_of.get(&at(2)).copied().unwrap_or_default();
		assert!(
			!routed.carry(here, T).is_empty(),
			"a step of another way to the neighbour is refused: {} steps of {} bytes kept for it by one opener",
			kept.0,
			kept.1
		);
	}

	#[test]
	fn routed_leaving_one_opener_does_not_shut_every_neighbour() {
		// One that opens ways through this node has them go on to eight
		// neighbours of its own naming: ports of one host, that never ask
		// for what they are told of. Along them it sends the longest steps
		// it may, as much as is kept for each, and tops up what is kept in
		// all through a ninth. A neighbour that it sends nothing to is
		// then told of nothing, by any other way: what is kept in all is
		// not the opener's to fill, by naming as many neighbours as it
		// likes.
		let mut routed = Routed::new(0);
		let port = |port: u16| SocketAddr::new(at(9).ip(), 5000 + port);
		let fits = super::LEAVING_BYTES_EACH / way::MAX_STEP;
		let mut circuit = 0;
		for to in 0..8 {
			for _ in 0..fits {
				circuit += 1;
				let step = leaving_step(port(to), circuit, 0, way::MAX_STEP);
				assert!(!routed.carry(step, T).is_empty());
			}
		}
		let left = super::LEAVING_BYTES - routed.leaving_bytes;
		assert!(left > way::STEPPED && left <= super::LEAVING_BYTES_EACH);
		let topped = leaving_step(port(8), 0, 0, left);
		assert!(!routed.carry(topped, T).is_empty());
		assert!((circuit as usize) < way::DEFAULT_EACH_HOST);
		// Another's way, to a neighbour that the opener sent nothing to:
		// what a wallet says that it is there.
		let here = leaving_step(at(3), 9999, 0, way::SIZES[1] + crate::onion::SEAL);
		assert!(
			!routed.carry(here, T).is_empty(),
			"a step to a neighbour that the opener never named is refused: {} bytes kept for {} neighbours of one host",
			routed.leaving_bytes,
			routed.leaving_of.len()
		);
	}

	#[test]
	fn routed_leaving_one_opener_does_not_shut_every_neighbour_by_count() {
		// The same, in number: short steps, of two datagrams each, along
		// as many ways to eight neighbours of the opener's naming (ports of
		// one host) as fill what is kept for each. Five megabytes in all,
		// a tenth of what is kept in bytes; and a neighbour that the opener
		// sends nothing to is told of nothing more.
		let mut routed = Routed::new(0);
		let port = |port: u16| SocketAddr::new(at(9).ip(), 5000 + port);
		let ways = super::LEAVING_EACH / super::LEAVING_WAY;
		assert_eq!(super::LEAVING_EACH * 8, super::LEAVING);
		assert!(ways * 8 < way::DEFAULT_EACH_HOST);
		let short = way::STEPPED + 1;
		for to in 0..8 {
			for circuit in 0..ways as u64 {
				for count in 0..super::LEAVING_WAY as u64 {
					let step = leaving_step(port(to), circuit, count, short);
					assert!(!routed.carry(step, T).is_empty());
				}
			}
		}
		let here = leaving_step(at(3), 9999, 0, way::SIZES[1] + crate::onion::SEAL);
		assert!(
			!routed.carry(here, T).is_empty(),
			"a step to a neighbour that the opener never named is refused: {} steps of {} bytes kept for {} neighbours of one host",
			routed.leaving.len(),
			routed.leaving_bytes,
			routed.leaving_of.len()
		);
	}

	#[test]
	fn routed_leaving_one_step_along_each_of_many_ways_does_not_shut_a_neighbour() {
		// One host opens as many ways as it may at each of two relays of
		// the list, and has them all pass through this node and go on to
		// the same neighbour: this node sees the two relays before it,
		// through which the ways of everybody come, and holds them to no
		// number of ways. Along each the host sends one short step (of two
		// datagrams) every ten seconds, which is kept so long. That is as
		// many steps as are kept for the neighbour, each along a way of its
		// own: no way holds more than another's would with one step. An
		// opening that another way goes on to that neighbour with, which is
		// always of two datagrams, is carried yet: that every way holds
		// little is no reason to shut the neighbour to one that holds
		// nothing.
		let mut routed = Routed::new(0);
		let ways = super::LEAVING_EACH;
		assert!(ways <= 2 * way::DEFAULT_EACH_HOST);
		let short = way::STEPPED + 1;
		for circuit in 0..ways as u64 {
			let step = leaving_step(at(2), circuit, 0, short);
			assert!(!routed.carry(step, T).is_empty());
		}
		let hello = crate::onion::HELLO_LEN;
		assert!(hello > way::STEPPED);
		let mut opening = leaving_step(at(2), 9999, 0, hello);
		opening.kind = way::OPEN;
		let kept = routed.leaving_of.get(&at(2)).copied().unwrap_or_default();
		assert!(
			!routed.carry(opening, T).is_empty(),
			"an opening that another way goes on to the neighbour with is refused: {} steps of {} bytes kept for it, one along each of as many ways",
			kept.0,
			kept.1
		);
	}

	#[test]
	fn routed_leaving_one_step_along_each_of_many_ways_does_not_shut_every_neighbour() {
		// The same, in all: one host opens as many ways as it may at each
		// of sixteen relays of the list, and has them all pass through
		// this node and go on to eight neighbours of its own naming (ports
		// of one host), as many to each as are kept for one. Along each it
		// sends one short step every ten seconds: five megabytes in all, a
		// tenth of what is kept in bytes. A neighbour that it sends
		// nothing to is told of an opening yet, by a way that holds
		// nothing.
		let mut routed = Routed::new(0);
		let port = |port: u16| SocketAddr::new(at(9).ip(), 5000 + port);
		let ways = super::LEAVING_EACH;
		assert_eq!(ways * 8, super::LEAVING);
		assert!(ways * 8 <= 16 * way::DEFAULT_EACH_HOST);
		let short = way::STEPPED + 1;
		for to in 0..8 {
			for circuit in 0..ways as u64 {
				let step = leaving_step(port(to), circuit, 0, short);
				assert!(!routed.carry(step, T).is_empty());
			}
		}
		let mut opening = leaving_step(at(3), 9999, 0, crate::onion::HELLO_LEN);
		opening.kind = way::OPEN;
		assert!(
			!routed.carry(opening, T).is_empty(),
			"an opening to a neighbour that the host never named is refused: {} steps of {} bytes kept for {} neighbours of its naming, one along each of as many ways",
			routed.leaving.len(),
			routed.leaving_bytes,
			routed.leaving_of.len()
		);
	}
}
