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
use crate::onion::{self, Bench, Cert, Handshakes, Hop, Opening, Pending};
use crate::shares::Shares;
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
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
/// What the last relay of a way is told first of all: what it has the
/// keys of ([`onion::KEYED_LEN`]), and after it, sealed under those
/// keys, whatever is said to it then.
const TELL_KEYED: u8 = 2;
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
///   the number of the announcement held for it at the end of this way,
///   or of a later one held anywhere; none being nothing; and after it,
///   1, where the same is held at the end of another way, for another
///   node that has the same wallet and says so as this one does
///   ([`crate::relay::Relay::still`]).
/// - ASK, from whoever pays a wallet: "what does the wallet of this id
///   announce?", answered ANNOUNCED with the announcement, or ABSENT with
///   the id. GIVE: "pass this on" (32 bytes that claim it, which only the
///   giver knows, and a sealed message: [`crate::relay::Claim`]), answered
///   NOTICE with the message's id and what became of it
///   ([`crate::relay::Notice`]).
/// - TAKE, from the node, down a wallet's way: a sealed message for it;
///   TAKEN, from the wallet: its id, that it came; and after it, if the
///   wallet would not take it (as what it cannot open, or does not
///   take), the code of a refusal ([`crate::relay::Notice`]), so that
///   the node keeps it no more; answered NOTED with the id, which says
///   nothing more than that the way still goes there. REPLY, from the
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
pub const NOTED: u8 = 20;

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
	12 << 10,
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

/// How many relays a way goes on to from its first, at the most: so that
/// no way is of more than three, as none that a node opens is. Each relay
/// is told by the one before it, in the count of the opening, how many it
/// may still go on to; holds itself to no more than this, whatever it is
/// told; and tells the next one fewer. So that whoever opens a way, even
/// a relay that opens it, has no more than three relays carry what it
/// says, and make keys for it, for one opening.
///
/// Every way is opened with this, whatever it is to be: so what a relay
/// is told tells it how many relays are before it on the way, and
/// nothing of whoever opened it. A relay after the first knows as much
/// already, near enough: it is not the first, as the one before it is a
/// relay; and ways are of three.
pub const FARTHEST: u64 = 2;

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

/// What the count of an opening (OPEN) says: how many relays more the way
/// may go on to from the one that it opens at, in its last two bits; and
/// in the rest, after what that relay's count of what it says back is to
/// begin ([`onion::Hop::begun_back`]), which is the count of the last that the
/// relay before it said back, of its own ([`Relayed::forward`]): so that
/// what the relay before passes back rises still. (Of whoever opens a
/// way, which counts nothing back, nothing.)
fn opening(left: u64, after: u64) -> u64 {
	after << 2 | left.min(3)
}

/// The window that what passes a relay along a way, one way or the
/// other, is held to, by its count: the highest block of the counts of
/// late ([`onion::SLOT_BITS`]), and which places of that block, and of
/// the one before it, have passed. What is of an older block does not
/// pass, nor what passed before: so that nothing is peeled, or covered,
/// twice with one stream, though it is sent again by whoever is before
/// or after, however long after. (Counts are turned so as to rise by
/// block on every stretch of a way: [`onion::Hop::turn`]. Two blocks
/// hold what overtook another on the way.)
#[derive(Clone, Copy, Debug, Default)]
struct Window {
	top: Option<u64>,
	now: u64,
	before: u64,
}

impl Window {
	/// Whether nothing of the count `count` passed of late, nor is it of a
	/// block before those: after which something has.
	fn passes(&mut self, count: u64) -> bool {
		let (block, place) = (count >> onion::SLOT_BITS, 1u64 << (count & 63));
		let (seen, top) = match self.top {
			None => (&mut self.now, block),
			Some(top) if block > top => {
				self.before = match block == top + 1 {
					true => self.now,
					false => 0,
				};
				self.now = 0;
				(&mut self.now, block)
			}
			Some(top) if block == top => (&mut self.now, top),
			Some(top) if block + 1 == top => (&mut self.before, top),
			Some(_) => return false,
		};
		if *seen & place != 0 {
			return false;
		}
		*seen |= place;
		self.top = Some(top);
		true
	}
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

/// The handshake keys of relays that whoever opens ways holds, by the
/// relays' ids: each of a certificate that the relay sent as a way was
/// opened through it, and that was checked.
///
/// With it, where the agreeing of keys is done for the ways that are
/// opened ([`Bench`]): as it is asked for, or beside.
#[derive(Default)]
pub struct Certs {
	held: HashMap<Digest, Cert>,
	pub bench: Bench,
}

impl Certs {
	pub fn new() -> Self {
		Self::default()
	}

	pub fn len(&self) -> usize {
		self.held.len()
	}

	pub fn is_empty(&self) -> bool {
		self.held.is_empty()
	}

	/// Lets go of the certificates that do not hold at `now` (in
	/// seconds).
	pub fn prune(&mut self, now: u64) {
		self.held.retain(|_, cert| cert.holds(now));
	}
}

/// The serial of the certificate of the relay `relay` that is held, if
/// it holds yet at `now` (in milliseconds): or nothing.
fn serial_held(certs: &Certs, relay: &Digest, now: u64) -> u64 {
	let held = certs.held.get(relay);
	let held = held.filter(|cert| cert.holds(now / 1000));
	held.map_or(0, |cert| cert.serial)
}

/// How many bytes may yet pass along a way, one way: as many as may at
/// once ([`Limits::burst`]) when nothing has passed for a while, fewer
/// by what passes, and more again with time ([`Limits::rate`]).
///
/// Whoever opens a way may send along it as fast as it likes, and each
/// byte of it is carried by every relay of the way: so a relay passes on
/// no more than this, and lets the rest fall, as what is lost falls.
/// What a wallet sends is far under it.
#[derive(Clone, Copy, Debug)]
struct Allowance {
	left: u64,
	/// When it was last added to, in milliseconds.
	at: u64,
}

impl Allowance {
	/// One with all that may pass at once, at the time `now`.
	fn full(limits: &Limits, now: u64) -> Self {
		Self {
			left: limits.burst,
			at: now,
		}
	}

	/// Whether `bytes` more may pass at the time `now`: and if they
	/// may, they have.
	fn passes(&mut self, limits: &Limits, bytes: usize, now: u64) -> bool {
		let since = now.saturating_sub(self.at);
		let more = since.saturating_mul(limits.rate) / 1000;
		// (Time that is too short to add a byte is not let go of.)
		if more > 0 {
			self.left = self.left.saturating_add(more).min(limits.burst);
			self.at = now;
		}
		match self.left.checked_sub(bytes as u64) {
			Some(left) => {
				self.left = left;
				true
			}
			None => false,
		}
	}
}

/// A way through this relay: who is before it, who after, its keys.
struct Through {
	before: (SocketAddr, u64),
	after: Option<(SocketAddr, u64)>,
	/// The keys: or, until whoever opened the way has sent what they are
	/// made of, the first keys, with what is `pending`.
	hop: Hop,
	pending: Option<Pending>,
	/// Of a way that this relay is the last of: the highest count of
	/// what has come to it, and which of the 64 up to it have. What has
	/// been here before is not taken again, and what overtook another on
	/// the way is.
	out: u64,
	window: u64,
	/// Of a way that goes on from this relay: the counts of what passed
	/// of late, going out and coming back ([`Window`]). What has been
	/// here before does not pass again.
	passed: Window,
	passed_back: Window,
	/// The count of the last thing that this relay itself said back.
	said: u64,
	seen: u64,
	/// How many bytes may yet pass along it: going out, and coming
	/// back.
	out_left: Allowance,
	back_left: Allowance,
	/// Whether the relay it went on to was told to open it, and has not
	/// answered: it answers once.
	extending: bool,
	/// How many relays more the way may go on to from this one
	/// ([`FARTHEST`]).
	left: u64,
}

impl Through {
	/// Whether nothing of the count `count` has come here before.
	fn fresh(&self, count: u64) -> bool {
		let behind = self.out.saturating_sub(count);
		count > self.out || (behind < 64 && self.window >> behind & 1 == 0)
	}

	/// Something of the count `count` has come here.
	fn came(&mut self, count: u64) {
		if count > self.out {
			let ahead = count - self.out;
			self.window = if ahead >= 64 {
				1
			} else {
				self.window << ahead | 1
			};
			self.out = count;
		} else if self.out - count < 64 {
			self.window |= 1 << (self.out - count);
		}
	}
}

/// How many ways a relay holds at the most, how many of them of one
/// host, and how long a way that nothing passes along is held (in
/// milliseconds): one that is used has something pass every half a
/// minute. And how many ways a host that is not a relay of the list
/// opens through the relay in a second, at the most: each opening has
/// the relay make keys with whoever opens, and keep a way.
///
/// They are a node's to set ([`crate::config`]). A host is held to its
/// number by the relay that it opens a way at, which is the only one
/// that knows it: the relays after that one see the relay before them,
/// through which the ways of everybody come. So whoever opens ways at
/// many relays, all on to one, is held by none of these: what that one
/// does, when it has as many ways as it holds, is let go of one of the
/// relay's before it that has the most ([`Relayed::open`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
	pub most: usize,
	pub each_host: usize,
	pub idle: u64,
	pub opens: usize,
	/// How many bytes pass along one way in a second, each way, at the
	/// most, over a while: and how many at once, having passed none for
	/// a while ([`Allowance`]). At once, no fewer than the longest step
	/// is ([`MAX_STEP`]).
	pub rate: u64,
	pub burst: u64,
}

/// What those are unless a node sets them.
pub const DEFAULT_MOST: usize = 200_000;
pub const DEFAULT_EACH_HOST: usize = 256;
pub const DEFAULT_IDLE: u64 = 150_000;
pub const DEFAULT_OPENS: usize = 8;
/// (What a wallet sends along a way is little: that it is there, every
/// half a minute, in twelve thousand bytes; now and then what it pays
/// with, or is paid with, in eighty thousand at the most; and a
/// transaction, in some two hundred and sixty thousand. Sixty-four
/// thousand a second, and half a million at once, is many times that.)
pub const DEFAULT_RATE: u64 = 64 << 10;
pub const DEFAULT_BURST: u64 = 512 << 10;

impl Default for Limits {
	fn default() -> Self {
		Self {
			most: DEFAULT_MOST,
			each_host: DEFAULT_EACH_HOST,
			idle: DEFAULT_IDLE,
			opens: DEFAULT_OPENS,
			rate: DEFAULT_RATE,
			burst: DEFAULT_BURST,
		}
	}
}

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
	/// What came, given back: the relay's keys are to be made beside
	/// first ([`Bench`]), and it is to come again then.
	Later(Vec<u8>),
}

/// What a way is let go by, where room is made of whoever holds it, the
/// least first: whether it has its keys (one that does not goes first, and
/// is let go once it has been waited on for as long as an opening is:
/// [`OPENING`]); and how young it is, the youngest first. Not when
/// something last passed along it, which whoever opened it sets for
/// nothing: one that was opened long since, and has its keys, is one that
/// was paid for.
type Held = (bool, Reverse<u64>);

/// Who holds a way that comes from `from`, where that is a relay of the
/// list (`listed`): the relay, by its address and port, through which the
/// ways of everybody come; or else the host, whatever its port, as ports
/// cost nothing. (So a node that is not a relay of the list, at the address
/// of one that is, is counted by itself.)
fn holder(from: SocketAddr, listed: bool) -> SocketAddr {
	match listed {
		true => from,
		false => SocketAddr::new(from.ip(), 0),
	}
}

/// The ways through a relay.
///
/// Each is found by who is before the relay on it, as whatever goes
/// out along it is, and by who is after, as whatever comes back is:
/// without going through the others, of which there may be very many,
/// and all of them one party's that would have the relay spend its
/// time looking.
pub struct Relayed {
	limits: Limits,
	/// The ways, by who is before the relay on each.
	through: HashMap<(SocketAddr, u64), Through>,
	/// Who is before the relay on the way that goes on to each.
	onward: HashMap<(SocketAddr, u64), (SocketAddr, u64)>,
	/// The ways of each that holds them ([`holder`]), each ranked by what
	/// is let go first ([`Held`]): so that how many a host has, which has
	/// the most, and which of its goes first, are found without going
	/// through them ([`crate::shares`]).
	held: Shares<SocketAddr, (SocketAddr, u64), Held>,
	/// The ways by when they are to be looked at for whether nothing has
	/// passed along them for too long: no later than they would be, as of
	/// when each was last looked at ([`Relayed::prune`]).
	idle: BTreeSet<(u64, (SocketAddr, u64))>,
	/// How many ways each host opened in the second of this number.
	opened: (u64, HashMap<SocketAddr, usize>),
	/// When the ways that nothing passes along were last looked for.
	pruned: u64,
	/// How many ways were let go to make room for another.
	evicted: u64,
}

impl Relayed {
	pub fn new(limits: Limits) -> Self {
		Self {
			limits,
			through: HashMap::new(),
			onward: HashMap::new(),
			held: Shares::new(),
			idle: BTreeSet::new(),
			opened: (0, HashMap::new()),
			pruned: 0,
			evicted: 0,
		}
	}

	/// Holds a way known by who is `before` the relay on it, of keys of
	/// nothing, which goes on to nobody: for the tests of what passes.
	#[cfg(test)]
	pub(crate) fn hold_blank(&mut self, before: (SocketAddr, u64), now: u64) {
		self.hold(
			Through {
				before,
				after: None,
				hop: crate::onion::Hop::blank(),
				pending: None,
				out: 0,
				window: 1,
				passed: Window::default(),
				passed_back: Window::default(),
				said: 0,
				seen: now,
				out_left: Allowance::full(&self.limits, now),
				back_left: Allowance::full(&self.limits, now),
				extending: false,
				left: 0,
			},
			false,
			now,
		);
	}

	/// Holds the way `through`, which comes from a relay of the list if
	/// `listed` ([`holder`]), at `now`: of no keys yet, where it is waiting on
	/// them.
	fn hold(&mut self, through: Through, listed: bool, now: u64) {
		let before = through.before;
		let keyed = through.pending.is_none();
		self.held
			.insert(holder(before.0, listed), before, (keyed, Reverse(now)));
		self.idle.insert((self.looked_at(&through, now), before));
		if let Some(after) = through.after {
			self.onward.insert(after, before);
		}
		self.through.insert(before, through);
	}

	/// When the way `through` is to be let go, if nothing passes along it
	/// meanwhile: when it has been idle for too long; or, while it has no
	/// keys, when it has waited on them for as long as an opening is
	/// ([`OPENING`]), whatever passes. Of one held since `opened`.
	fn looked_at(&self, through: &Through, opened: u64) -> u64 {
		match through.pending {
			Some(_) => opened.saturating_add(OPENING),
			None => through.seen.saturating_add(self.limits.idle),
		}
	}

	/// Holds the way known by who is `before` the relay on it no more:
	/// what it was.
	fn let_go(&mut self, before: &(SocketAddr, u64)) -> Option<Through> {
		let through = self.through.remove(before)?;
		if let Some(after) = through.after {
			self.onward.remove(&after);
		}
		self.held.remove(before);
		// (What is kept of when it is to be looked at is let go when it is
		// looked at: [`Relayed::prune`].)
		Some(through)
	}

	/// The way that goes on to who is `after` the relay on it.
	fn of_after(&mut self, after: &(SocketAddr, u64)) -> Option<&mut Through> {
		let before = self.onward.get(after)?;
		self.through.get_mut(before)
	}

	pub fn len(&self) -> usize {
		self.through.len()
	}

	pub fn is_empty(&self) -> bool {
		self.through.is_empty()
	}

	/// How many ways were let go to make room for another, since the
	/// relay began.
	pub fn evicted(&self) -> u64 {
		self.evicted
	}

	fn of_before(&mut self, from: SocketAddr, circuit: u64) -> Option<&mut Through> {
		self.through.get_mut(&(from, circuit))
	}

	/// Whoever is at `from` opens a way through this relay, known between
	/// the two as `circuit`, with `hello`, at the time `now`: the answer,
	/// to be sent back. `left` is how many relays more the way may go on
	/// to from this one, as the opening says (its count), and no more than
	/// [`FARTHEST`] whatever it says. `handshakes` are the relay's keys;
	/// `chance` 32 random bytes; `listed` whether `from` is a relay of the
	/// list, which is held to no number of ways. None, if it is no hello,
	/// the way is open already, or there is no room: or if the answer is
	/// to be made beside first (`bench`), with nothing changed, for this
	/// to be asked again once it is.
	///
	/// Whether there is room is seen before anything is made, so that a
	/// relay that has none is at no cost to say so. With as many ways
	/// held as may be, there is room all the same for a host that has
	/// fewer than the host that has the most: the way of that host's
	/// that it is longest since anything passed along is let go. So a
	/// relay whose ways are all taken goes on serving those that have
	/// few, and whoever took the most loses them first.
	#[allow(clippy::too_many_arguments)]
	pub fn open(
		&mut self,
		(handshakes, bench): (&Handshakes, &mut Bench),
		from: SocketAddr,
		(circuit, left): (u64, u64),
		hello: &[u8],
		chance: &[u8; 32],
		listed: bool,
		now: u64,
	) -> Option<Step> {
		// (Once a second, and not for each opening: and of no more ways than
		// may be idle by now, whatever the relay holds.)
		if now.saturating_sub(self.pruned) >= 1000 {
			self.prune(now);
		}
		// How many a host opened in this second, first of all: it costs
		// nothing to count.
		if self.opened.0 != now / 1000 {
			self.opened = (now / 1000, HashMap::new());
		}
		let of = holder(from, listed);
		let lately = self.opened.1.get(&of).copied().unwrap_or(0);
		if !listed && lately >= self.limits.opens {
			return None;
		}
		let holds = self.held.count(&of);
		let room = listed || holds < self.limits.each_host;
		if !room || self.of_before(from, circuit).is_some() {
			return None;
		}
		// With as many ways as may be, room is made of whoever holds the
		// most, where this one would then hold no more: none keeps its place
		// by opening first ([`Held`], [`crate::shares`]). Found at once,
		// whatever the relay holds.
		let full = self.through.len() >= self.limits.most;
		let makes_room = match full {
			true => Some(self.held.room(holds + 1)?),
			false => None,
		};
		let (pending, answer) = bench.answer(handshakes, hello, chance)??;
		if let Some(gone) = makes_room {
			self.let_go(&gone);
			self.evicted += 1;
		}
		*self.opened.1.entry(of).or_default() += 1;
		// (What it says back is counted on from after what the relay before
		// it said, as the opening says: [`opening`].)
		let said = pending.first.begun_back(left >> 2);
		self.hold(
			Through {
				before: (from, circuit),
				after: None,
				hop: pending.first.clone(),
				pending: Some(pending),
				out: 0,
				window: 1,
				passed: Window::default(),
				passed_back: Window::default(),
				said,
				seen: now,
				out_left: Allowance::full(&self.limits, now),
				back_left: Allowance::full(&self.limits, now),
				extending: false,
				left: (left & 3).min(FARTHEST),
			},
			listed,
			now,
		);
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
	/// says and the way may go on so far (`fresh` is a number to know that
	/// stretch by), or given to whoever uses the way. The first thing said to it is what it has
	/// the keys of, with `handshakes`, and whatever else under those:
	/// which are made beside first, where that is done (`bench`), with
	/// nothing changed, and what came given back to come again.
	#[allow(clippy::too_many_arguments)]
	pub fn forward(
		&mut self,
		(handshakes, bench): (Option<&Handshakes>, &mut Bench),
		from: SocketAddr,
		circuit: u64,
		count: u64,
		mut bytes: Vec<u8>,
		fresh: u64,
		now: u64,
	) -> Out {
		let Some(way) = self.through.get_mut(&(from, circuit)) else {
			return Out::Nothing;
		};
		// No more of it than may pass along one way: the rest falls,
		// before anything is done with it.
		if !way.out_left.passes(&self.limits, bytes.len(), now) {
			return Out::Nothing;
		}
		if let Some((to, circuit)) = way.after {
			if !way.passed.passes(count) {
				return Out::Nothing;
			}
			way.seen = now;
			way.hop.peel(count, &mut bytes);
			return Out::Step(Step {
				to,
				circuit,
				kind: FORWARD,
				count: way.hop.turned(count),
				bytes,
			});
		}
		// The last: which thing of the way it is, is its to know. (And
		// only what opens counts as having come.)
		let which = way.hop.turned(count);
		if !way.fresh(which) {
			return Out::Nothing;
		}
		let Some(said) = onion::open(&way.hop, count, &bytes) else {
			return Out::Nothing;
		};
		let Some(said) = emptied(&said) else {
			way.came(which);
			return Out::Nothing;
		};
		// The keys, first of all: and what is said under them.
		let under;
		let said = match &way.pending {
			Some(pending) => {
				let rest = said.strip_prefix(&[TELL_KEYED]);
				let Some((keyed, sealed)) =
					rest.and_then(|rest| rest.split_at_checked(onion::KEYED_LEN))
				else {
					return Out::Nothing;
				};
				let Some(hop) =
					handshakes.map(|handshakes| bench.keyed(pending, handshakes, keyed))
				else {
					return Out::Nothing;
				};
				// (Made beside, and not yet: nothing has come, until it
				// comes again.)
				let Some(hop) = hop else {
					return Out::Later(bytes);
				};
				let opened = hop.and_then(|hop| Some((onion::open(&hop, count, sealed)?, hop)));
				let Some((opened, hop)) = opened else {
					way.came(which);
					return Out::Nothing;
				};
				(way.hop, way.pending) = (hop, None);
				// (Ranked as one that has its keys: [`Held`].)
				let before = (from, circuit);
				if let Some(&(holder, (_, since))) = self.held.get(&before) {
					self.held.insert(holder, before, (true, since));
				}
				under = opened;
				&under[..]
			}
			None => said,
		};
		way.came(which);
		way.seen = now;
		match said.split_first() {
			Some((&TELL_EXTEND, rest)) if rest.len() == 6 + onion::HELLO_LEN => {
				let ip: [u8; 4] = rest[..4].try_into().expect("four bytes");
				let to = SocketAddr::from((ip, u16::from_le_bytes([rest[4], rest[5]])));
				// (Not back the way it came; and not farther than the way may
				// go, which is checked before the next relay is told
				// anything, so that it makes no keys for it.)
				if to == from || way.left == 0 {
					return Out::Nothing;
				}
				way.after = Some((to, fresh));
				way.extending = true;
				self.onward.insert((to, fresh), (from, circuit));
				// (And after what the relay that it goes on to is to count
				// what it says back: this one's, that it says next.)
				Out::Step(Step {
					to,
					circuit: fresh,
					kind: OPEN,
					count: opening(way.left - 1, way.said + 1),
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
	/// answered the opening: its answer, said back along the way. Once,
	/// for each time it was told to open it, and as what comes back is
	/// ([`Relayed::back`]): what that relay says of itself is not said
	/// back as often as it likes.
	pub fn opened(
		&mut self,
		from: SocketAddr,
		circuit: u64,
		answer: &[u8],
		now: u64,
	) -> Option<Step> {
		let limits = self.limits;
		let way = self.of_after(&(from, circuit))?;
		if !way.extending || !way.back_left.passes(&limits, MIDDLE, now) {
			return None;
		}
		way.extending = false;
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
			count: way.hop.turn_back(way.said),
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
		let limits = self.limits;
		let way = self.of_after(&(from, circuit))?;
		if !way.back_left.passes(&limits, bytes.len(), now) || !way.passed_back.passes(count) {
			return None;
		}
		way.seen = now;
		let count = way.hop.turn_back(count);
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
			.filter(|through| through.after.is_none() && through.pending.is_none())?;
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
			count: way.hop.turn_back(way.said),
			bytes,
		})
	}

	/// Whether the way known by who is before this relay on it is here.
	pub fn holds(&self, way: &(SocketAddr, u64)) -> bool {
		self.through.contains_key(way)
	}

	/// The number that the way known by who is before this relay on it
	/// is bound by ([`Hop::bind`]): once it has its keys.
	pub fn bind_of(&self, way: &(SocketAddr, u64)) -> Option<u64> {
		let through = self
			.through
			.get(way)
			.filter(|through| through.pending.is_none());
		Some(through?.hop.bind())
	}

	/// Whether a way through here goes on to `after`, known between the
	/// two by that number.
	pub fn goes_on_to(&self, after: &(SocketAddr, u64)) -> bool {
		self.onward.contains_key(after)
	}

	/// Whoever is before this relay on a way says that it is no more: it
	/// is forgotten, and the relay after told the same.
	pub fn close(&mut self, from: SocketAddr, circuit: u64) -> Option<Step> {
		let (to, circuit) = self.let_go(&(from, circuit))?.after?;
		Some(Step {
			to,
			circuit,
			kind: CLOSE,
			count: 0,
			bytes: vec![0],
		})
	}

	/// Forgets the ways that nothing has passed along for too long.
	///
	/// And those that have waited on their keys for as long as an opening is
	/// ([`OPENING`]). Each is looked at no sooner than it may be idle, and
	/// is looked at again later if something passed along it since: so no
	/// more are looked at than may be by now, whatever the relay holds.
	pub fn prune(&mut self, now: u64) {
		while let Some(&(at, before)) = self.idle.first() {
			if at > now {
				break;
			}
			self.idle.pop_first();
			let Some(through) = self.through.get(&before) else {
				continue;
			};
			let opened = self
				.held
				.get(&before)
				.map_or(now, |(_, (_, since))| since.0);
			let due = self.looked_at(through, opened);
			match due <= now {
				true => drop(self.let_go(&before)),
				false => drop(self.idle.insert((due, before))),
			}
		}
		self.pruned = now;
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
	/// A relay answered, and what is agreed with it is to be made beside
	/// first ([`Bench`]): its certificate checked, if it sent one, and
	/// the keys made. Nothing of the way is changed: what came is to
	/// come again once that is made.
	Later,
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
	/// What the last relay is to be sent for it to have the keys, with
	/// the next thing said along the way, and the keys: until then the
	/// last of `hops` is the first keys.
	keyed: Option<([u8; onion::KEYED_LEN], Hop)>,
	/// Whether that was sent, and the last relay has said nothing since:
	/// what is said to it before it has the keys says nothing to it, so
	/// nothing more is said until it is known to have them.
	keying: bool,
	/// The count of the last thing that was sent out along it, to its
	/// last relay: begun anew for each relay that it goes on to
	/// ([`Way::grown`]).
	sent: u64,
	pub purpose: Purpose,
	/// Of a way that the wallet sends by: what it is for, so that no two
	/// things go by one way unless they are for one wallet.
	pub tag: Digest,
	/// When a spare last said that it is there yet.
	pub said: u64,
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
	/// `now`: and the opening to send to that relay, which may go on to
	/// [`FARTHEST`] relays more, and no farther. `chance` is 96
	/// random bytes, and `certs` what is held of relays' handshake keys.
	pub fn begin(
		circuit: u64,
		path: Vec<(Digest, SocketAddr)>,
		purpose: Purpose,
		(chance, certs): (&[u8; 96], &mut Certs),
		now: u64,
	) -> (Self, Step) {
		let serial = serial_held(certs, &path[0].0, now);
		let opening = certs.bench.opening(chance, serial);
		let step = Step {
			to: path[0].1,
			circuit,
			kind: OPEN,
			count: FARTHEST,
			bytes: opening.hello().to_vec(),
		};
		let way = Self {
			circuit,
			hops: Vec::with_capacity(path.len()),
			path,
			opening: Some(opening),
			keyed: None,
			keying: false,
			sent: 0,
			purpose,
			tag: [0; 32],
			said: 0,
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

	/// Whether its last relay was sent what its keys are made of, and has
	/// not said anything since: what is to be said along the way waits.
	pub fn keying(&self) -> bool {
		self.keying
	}

	/// The number that this way and its last relay know, and nobody
	/// else: none (nothing) until it is open.
	pub fn bind(&self) -> u64 {
		let keys = self.keyed.as_ref().map(|keyed| &keyed.1);
		keys.or(self.hops.last())
			.filter(|_| self.ready())
			.map_or(0, Hop::bind)
	}

	/// The relay that is being added has answered with `answer`: the way
	/// is a relay longer, and goes on to the next, if there is one.
	fn grown(&mut self, answer: &[u8], chance: &[u8; 96], certs: &mut Certs) -> Came {
		let relay = self.path[self.hops.len()].0;
		// (What the second secret is sealed with is of the chance, and
		// is nothing that is sent.)
		let mut sponge = crate::keccak::Sponge::shake256();
		let sealing: [u8; 32] = sponge.absorb(b"tab way seal").absorb(chance).squeezed();
		let now = self.seen / 1000;
		let Some(opening) = self.opening.as_ref() else {
			return Came::Bad;
		};
		let held = certs.held.get(&relay);
		let agreed = (certs.bench).agreed(opening, (&relay, answer), held, &sealing, now);
		// (Made beside, and not yet: the opening is as it was.)
		let Some(agreed) = agreed else {
			return Came::Later;
		};
		self.opening = None;
		let Some(agreed) = agreed else {
			return Came::Bad;
		};
		if let Some(cert) = agreed.cert {
			// An older one than is held is not the relay's last: it is of
			// a key that the relay has done with, and whoever sends it has
			// that key and may not be the relay.
			let older = |held: &Cert| cert.serial < held.serial;
			if certs.held.get(&relay).is_some_and(older) {
				return Came::Bad;
			}
			certs.held.insert(relay, cert);
		}
		// What is sent to it is counted on from after what was sent to the
		// last before it, and further by chance ([`onion::Hop::begun`]): so
		// that what passes the relays before rises still, and the count
		// tells it nothing of what went before it was on the way.
		let mut sponge = crate::keccak::Sponge::shake256();
		let further: [u8; 8] = sponge.absorb(b"tab way count").absorb(chance).squeezed();
		let further = u64::from_le_bytes(further);
		self.sent = agreed.first.begun(self.sent, further);
		self.hops.push(agreed.first);
		self.keyed = Some((agreed.keyed, agreed.hop));
		if self.ready() {
			return Came::Ready;
		}
		self.waiting = Some(self.seen);
		Came::Step(self.reach(chance, certs))
	}

	/// Tells the last relay that there is to go on to the next of the
	/// path.
	fn reach(&mut self, chance: &[u8; 96], certs: &mut Certs) -> Step {
		let (id, next) = self.path[self.hops.len()];
		let serial = serial_held(certs, &id, self.seen);
		let opening = certs.bench.opening(chance, serial);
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

	/// Whether the relay at `at` is one of the way's.
	pub fn passes_at(&self, at: &SocketAddr) -> bool {
		self.path.iter().any(|relay| relay.1 == *at)
	}

	/// Its relays, the nearest first.
	pub fn relays(&self) -> &[(Digest, SocketAddr)] {
		&self.path
	}

	/// Whether it is a spare that can be gone on from now: open, and its
	/// last relay known to have the keys.
	pub fn spare(&self) -> bool {
		self.purpose == Purpose::Spare && self.ready() && !self.keying && self.keyed.is_none()
	}

	/// Goes on from a way that is open, to one relay more: what is to be
	/// sent. It is open again when that relay has answered. Not to a relay
	/// that it passes through already, nor farther than a way goes
	/// ([`FARTHEST`]).
	pub fn extend(
		&mut self,
		to: (Digest, SocketAddr),
		(chance, certs): (&[u8; 96], &mut Certs),
		now: u64,
	) -> Option<Step> {
		let far = self.path.len() as u64 > FARTHEST;
		if !self.ready() || far || self.passes(&to.0) {
			return None;
		}
		self.path.push(to);
		(self.began, self.waiting) = (now, Some(now));
		Some(self.reach(chance, certs))
	}

	fn wrapped(&mut self, whole: &[u8], least: usize) -> Step {
		self.sent += 1;
		// To a relay that has not the keys yet: what they are made of, and
		// what is said under them, all under the first keys. From then
		// on the keys are the relay's.
		let (count, bytes) = match self.keyed.take() {
			Some((keyed, hop)) => {
				let last = self.hops.last_mut().expect("a relay that answered");
				let under = onion::seal_out(&hop, last.turn(self.sent), whole);
				let first = [&[TELL_KEYED][..], &keyed, &under].concat();
				let wrapped =
					onion::wrap(&self.hops, self.sent, &filled(&first, least.max(MIDDLE)));
				*self.hops.last_mut().expect("a relay that answered") = hop;
				self.keying = true;
				wrapped
			}
			None => onion::wrap(&self.hops, self.sent, &filled(whole, least)),
		};
		Step {
			to: self.path[0].1,
			circuit: self.circuit,
			kind: FORWARD,
			count,
			bytes,
		}
	}

	/// The first relay has answered the opening, at `now`.
	pub fn opened(
		&mut self,
		answer: &[u8],
		(chance, certs): (&[u8; 96], &mut Certs),
		now: u64,
	) -> Came {
		// (Only what is the answer counts as one: what is not leaves the
		// way waiting as it was.)
		let before = (self.seen, self.waiting);
		(self.seen, self.waiting) = (now, None);
		let came = match self.hops.is_empty() {
			true => self.grown(answer, chance, certs),
			// (The first relay's answer, come twice: as a datagram may.)
			false => Came::Late,
		};
		if matches!(came, Came::Bad | Came::Later | Came::Late) {
			(self.seen, self.waiting) = before;
		}
		came
	}

	/// Something has come back along the way, at `now`: the `count`-th of
	/// whichever relay said it.
	pub fn back(
		&mut self,
		count: u64,
		bytes: &[u8],
		(chance, certs): (&[u8; 96], &mut Certs),
		now: u64,
	) -> Came {
		// (Only what a relay of the way said counts as heard: what is not,
		// or what was heard before and is sent again by whoever kept it,
		// leaves the way waiting as it was, to be given up in its time if
		// nothing else comes.)
		let before = (self.seen, self.waiting);
		let unwrapped = onion::unwrap(&self.hops, count, bytes);
		// (And what does not open is nothing to it, and is passed over:
		// as an answer of the last relay but one that comes after the way
		// went on from it, or what somebody on the way to the first
		// relay made up, who is not to end the way by it.)
		let Some(said) = unwrapped.as_deref().and_then(emptied).map(<[u8]>::to_vec) else {
			return Came::Late;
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
		let keying = self.keying;
		(self.seen, self.waiting, self.keying) = (now, None, false);
		match said.split_first() {
			Some((&SAID_EXTENDED, answer)) if !self.ready() => {
				let came = self.grown(answer, chance, certs);
				if matches!(came, Came::Bad | Came::Later) {
					(self.seen, self.waiting) = before;
				}
				// (To come again, as if it had not come.)
				if came == Came::Later {
					self.heard.pop_back();
					self.keying = keying;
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
		if !self.ready() || self.keying {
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
	use crate::onion::{self, Bench, Handshakes, relay_of};
	use crate::sealed;
	use crate::way::{
		ABSENT, ANNOUNCED, ASK, BACK, CLOSE, Came, Certs, FARTHEST, FORWARD, GIVE, HELD, HERE,
		HERE_HELD, Limits, MIDDLE, NOTICE, OPEN, OPENED, Out, PING, PONG, PUBLISH, PUBLISHED,
		Purpose, Relayed, SIZES, STEPPED, STILL, Step, Way, emptied, filled,
	};
	use std::net::SocketAddr;

	fn at(host: u8) -> SocketAddr {
		SocketAddr::from(([10, 0, 0, host], 3737))
	}

	/// Three relays and whoever opens a way through them, with nothing
	/// between them but what each says is to be sent.
	struct World {
		keys: Vec<(Digest, Handshakes)>,
		/// What whoever opens the ways holds of the relays' handshake keys.
		certs: Certs,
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
			let keys: Vec<_> = (1..=3u8).map(|seed| relay_of(seed, 0)).collect();
			let relays = (0..3).map(|_| Relayed::new(Limits::default())).collect();
			Self {
				keys,
				certs: Certs::new(),
				relays,
				given: vec![Vec::new(); 3],
				fresh: 1000,
			}
		}

		fn path(&self) -> Vec<(Digest, SocketAddr)> {
			(0..3)
				.map(|at_| (self.keys[at_].0, at(at_ as u8 + 1)))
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
						(&self.keys[i].1, &mut Bench::new()),
						from,
						(step.circuit, step.count),
						&step.bytes,
						&[i as u8; 32],
						false,
						0,
					),
					OPENED => relay.opened(from, step.circuit, &step.bytes, 0),
					BACK => relay.back(from, step.circuit, step.count, step.bytes, 0),
					CLOSE => relay.close(from, step.circuit),
					FORWARD => match relay.forward(
						(Some(&self.keys[i].1), &mut Bench::new()),
						from,
						step.circuit,
						step.count,
						step.bytes,
						self.fresh,
						0,
					) {
						Out::Step(step) => Some(step),
						Out::Said { way, said } => return (None, Some((way, said))),
						Out::Nothing | Out::Later(_) => None,
					},
					_ => None,
				};
				match next {
					Some(next) => (from, step) = (here, next),
					None => return (None, None),
				}
			}
		}

		/// Opens a way through `path`, known to the first as `circuit`,
		/// and says something along it and has the answer: so that its
		/// last relay has the keys.
		fn open(&mut self, circuit: u64, path: Vec<(Digest, SocketAddr)>) -> Way {
			let mut way = self.opened(circuit, path);
			let last = way.end().1;
			let step = way.say(&[PING]).unwrap();
			assert!(way.keying() && way.say(b"too soon").is_none());
			let (known_by, said) = self.carry(at(ME), step).1.expect("it comes there");
			assert_eq!(said, [PING]);
			let SocketAddr::V4(there) = last else {
				panic!("an address of the tests");
			};
			let relay = &mut self.relays[there.ip().octets()[3] as usize - 1];
			let step = relay.say(known_by, &[PONG], 0).unwrap();
			let came = self.carry(last, step).0.unwrap();
			assert_eq!(self.back(&mut way, &came), Came::Said(vec![PONG]));
			assert!(!way.keying());
			way
		}

		/// Opens a way through `path`, known to the first as `circuit`:
		/// with nothing said along it yet.
		fn opened(&mut self, circuit: u64, path: Vec<(Digest, SocketAddr)>) -> Way {
			let mut certs = std::mem::take(&mut self.certs);
			let begun = Way::begin(circuit, path, Purpose::Session, (&[50; 96], &mut certs), 0);
			let (mut way, mut step) = begun;
			let mut chance = 51u8;
			loop {
				let came = self.carry(at(ME), step).0.expect("an answer comes back");
				chance += 1;
				let with = (&[chance; 96], &mut certs);
				let next = match came.kind {
					OPENED => way.opened(&came.bytes, with, 0),
					_ => way.back(came.count, &came.bytes, with, 0),
				};
				match next {
					Came::Step(next) => step = next,
					Came::Ready => break,
					other => panic!("{:?}", other),
				}
			}
			self.certs = certs;
			way
		}

		/// What came back along `way`, to whoever opened it.
		fn back(&mut self, way: &mut Way, came: &Step) -> Came {
			way.back(came.count, &came.bytes, (&[0; 96], &mut self.certs), 0)
		}

		/// As many relays as `many`, and whoever opens a way through
		/// them: the relays at the hosts 1 and on.
		fn of(many: u8) -> Self {
			let keys: Vec<_> = (1..=many).map(|seed| relay_of(seed, 0)).collect();
			let relays = (0..many).map(|_| Relayed::new(Limits::default())).collect();
			Self {
				keys,
				certs: Certs::new(),
				relays,
				given: vec![Vec::new(); many.into()],
				fresh: 1000,
			}
		}

		/// The relays of the indexes `which`, in that order: a path.
		fn through(&self, which: &[usize]) -> Vec<(Digest, SocketAddr)> {
			let relay = |at_: &usize| (self.keys[*at_].0, at(*at_ as u8 + 1));
			which.iter().map(relay).collect()
		}

		/// Begins a way through `path`, known to the first as `circuit`,
		/// and goes on with it, relay by relay, so long as the relays
		/// answer: the way, however far it came.
		fn tried(&mut self, circuit: u64, path: Vec<(Digest, SocketAddr)>) -> Way {
			let begun = Way::begin(
				circuit,
				path,
				Purpose::Send,
				(&[50; 96], &mut self.certs),
				0,
			);
			let (mut way, mut step) = begun;
			let mut chance = 51u8;
			while let (Some(came), _) = self.carry(at(ME), step) {
				chance = chance.wrapping_add(1);
				let mut certs = std::mem::take(&mut self.certs);
				let with = (&[chance; 96], &mut certs);
				let next = match came.kind {
					OPENED => way.opened(&came.bytes, with, 0),
					_ => way.back(came.count, &came.bytes, with, 0),
				};
				self.certs = certs;
				match next {
					Came::Step(next) => step = next,
					_ => break,
				}
			}
			way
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
		// The relay that each went on to answered the opening once: an
		// answer said again is not said back.
		for relay in &mut world.relays[..2] {
			let after = *relay.onward.keys().next().unwrap();
			assert!(relay.opened(after.0, after.1, &[0; 10], 0).is_none());
		}
		assert_eq!(world.relays[2].bind_of(&(at(2), world.fresh + 9)), None);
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
		assert_eq!(world.back(&mut way, &came), Came::Said(answer.to_vec()));
		for round in 0..3u8 {
			let step = way.say(&[round; 40]).unwrap();
			assert_eq!(world.carry(at(ME), step).1.unwrap().1, [round; 40]);
			let step = world.relays[2].say(known_by, &[round; 9], 0).unwrap();
			let came = world.carry(at(3), step).0.unwrap();
			assert_eq!(world.back(&mut way, &came), Came::Said(vec![round; 9]));
		}
		// What came back once, again: late.
		let step = world.relays[2].say(known_by, b"once", 0).unwrap();
		let came = world.carry(at(3), step).0.unwrap();
		assert_eq!(world.back(&mut way, &came), Came::Said(b"once".to_vec()));
		assert_eq!(world.back(&mut way, &came), Came::Late);
	}

	#[test]
	fn way_lengths() {
		// What goes along a way is of a few lengths, whatever it is: a
		// word is one datagram; and going on to another relay, saying a
		// wallet is there, and asking after one are of one length, both
		// ways.
		let mut world = World::new();
		// (More is said here, at one moment, than may pass along a way
		// at once: which is not what this is of.)
		for relay in &mut world.relays {
			relay.limits.burst = u64::MAX;
		}
		let path = world.path();
		let mut way = world.open(7, path);
		let seal = onion::SEAL;
		let opening: Vec<usize> = world.given.iter().flatten().map(Vec::len).collect();
		let (hello, answer) = (onion::HELLO_LEN, onion::ANSWER_LEN);
		assert!(
			opening
				.iter()
				.all(|len| [hello, answer, MIDDLE + seal, STEPPED].contains(len)),
			"{:?}",
			opening
		);
		// A way opened by whoever holds the relays' certificates already:
		// the answers are a datagram each.
		world.given.iter_mut().for_each(Vec::clear);
		world.open(8, world.path());
		let opening: Vec<usize> = world.given.iter().flatten().map(Vec::len).collect();
		assert!(
			opening
				.iter()
				.all(|len| [hello, onion::SEALED_LEN, MIDDLE + seal, STEPPED].contains(len)),
			"{:?}",
			opening
		);
		// The first thing said to the last relay carries what its keys
		// are made of, and is of the middle length whatever it is.
		let mut unsaid = world.opened(9, world.path());
		let first = unsaid.say(&[PING; 10]).unwrap();
		assert_eq!(first.bytes.len(), MIDDLE + seal);
		assert_eq!(world.carry(at(ME), first).1.unwrap().1, [PING; 10]);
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
			let came = way.back(came.count, &came.bytes, (&[0; 96], &mut Certs::new()), 0);
			assert_eq!(came, Came::Said(answer.to_vec()));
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
			(SIZES[1], SIZES[0])
		);
		assert_eq!(
			lengths(&message(11_000), &with(NOTICE, &[0; 34])),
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
		let mut none = Certs::new();
		let (_, again) = Way::begin(7, path.clone(), Purpose::Send, (&[50; 96], &mut none), 0);
		assert_eq!(world.carry(at(ME), again), (None, None));
		// A way through a relay that is not the one that the list names.
		let mut wrong = path.clone();
		wrong[0].0 = world.keys[1].0;
		let (mut way, step) =
			Way::begin(9, wrong.clone(), Purpose::Send, (&[60; 96], &mut none), 0);
		let came = world.carry(at(ME), step).0.unwrap();
		let opened = way.opened(&came.bytes, (&[61; 96], &mut Certs::new()), 0);
		assert_eq!(opened, Came::Bad);
		// And where whoever opens the way holds the named relay's key
		// already, and is sent none: the way seems open, and what is said
		// along it comes to nothing, for whoever answered has not the
		// keys.
		let mut posed = world.opened(10, wrong[..1].to_vec());
		let step = posed.say(b"to nobody").unwrap();
		assert_eq!(world.carry(at(ME), step), (None, None));
		// What comes back that is not of the way: passed over, and the
		// way is as it was.
		let mut way = world.open(11, path.clone());
		let nothing = Step {
			count: 1,
			bytes: b"nothing".to_vec(),
			..way.closing()
		};
		assert_eq!(world.back(&mut way, &nothing), Came::Late);
		assert_eq!(way.say(b"x").map(|step| step.kind), Some(FORWARD));
		assert_eq!(way.extend(path[0], (&[80; 96], &mut none), 0), None);
		// A way of two that goes on to a third.
		let mut two = world.open(21, path[..2].to_vec());
		let step = two
			.extend(path[2], (&[84; 96], &mut world.certs), 5)
			.unwrap();
		assert!(!two.ready() && two.say(b"x").is_none());
		let came = world.carry(at(ME), step).0.unwrap();
		let grown = two.back(came.count, &came.bytes, (&[85; 96], &mut world.certs), 0);
		assert_eq!(grown, Came::Ready);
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
	fn way_goes_not_round_again() {
		// A way that goes round the same relays, again and again, is not
		// carried round: else whoever opens it has each relay carry what
		// it says as often as the way goes round, for the cost of saying
		// it once.
		let mut world = World::new();
		let round = world.path();
		let path: Vec<_> = round.iter().cycle().take(9).copied().collect();
		let (mut way, mut step) =
			Way::begin(7, path, Purpose::Send, (&[50; 96], &mut world.certs), 0);
		let mut chance = 51u8;
		// Gone on with, relay by relay, so long as the relays answer.
		while let (Some(came), _) = world.carry(at(ME), step) {
			chance += 1;
			let mut certs = std::mem::take(&mut world.certs);
			let with = (&[chance; 96], &mut certs);
			let next = match came.kind {
				OPENED => way.opened(&came.bytes, with, 0),
				_ => way.back(came.count, &came.bytes, with, 0),
			};
			world.certs = certs;
			match next {
				Came::Step(next) => step = next,
				_ => break,
			}
		}
		if !way.ready() {
			return;
		}
		// Open round three times: one thing said along it, and what each
		// relay was given of it.
		world.given.iter_mut().for_each(Vec::clear);
		let step = way.say(&[PING; 10]).unwrap();
		world.carry(at(ME), step);
		let given: Vec<usize> = world.given.iter().map(Vec::len).collect();
		assert!(
			given.iter().all(|given| *given <= 1),
			"a way of {} relays through three is open, and each relay carried one thing said along it so many times: {:?}",
			way.relays().len(),
			given
		);
	}

	#[test]
	fn way_goes_not_on_and_on() {
		// A way of nine relays, each of them another, is not opened: no
		// way that a node opens is of more than three, and through nine,
		// whoever opens it has nine relays carry what it says, each its
		// whole length, for the cost of saying it once. That no relay
		// comes twice on it is nothing to that.
		let mut world = World::of(9);
		let path = world.through(&(0..9).collect::<Vec<_>>());
		let way = world.tried(7, path);
		assert!(
			!way.ready(),
			"a way of {} relays, none of them twice, is open to its end",
			way.relays().len()
		);
	}

	#[test]
	fn way_goes_not_round_by_other_neighbours() {
		// A way that goes round four relays, coming to each again but
		// never from and to the same two as before, is not carried
		// round either: that a relay is not gone through again between
		// the same neighbours is no bound, where there are more than
		// three to go round.
		let mut world = World::of(4);
		let round = [0, 1, 2, 0, 1, 3, 0, 2, 1, 0, 2, 3, 0, 1];
		let path = world.through(&round);
		let mut way = world.tried(7, path);
		if !way.ready() {
			return;
		}
		world.given.iter_mut().for_each(Vec::clear);
		let step = way.say(&[PING; 10]).unwrap();
		world.carry(at(ME), step);
		let given: Vec<usize> = world.given.iter().map(Vec::len).collect();
		assert!(
			given.iter().all(|given| *given <= 1),
			"a way of {} relays through four is open, and each relay carried one thing said along it so many times: {:?}",
			way.relays().len(),
			given
		);
	}

	#[test]
	fn way_holds_not_many_relays_for_one() {
		// A way that is never said along costs the relays all the same:
		// each relay it goes on to makes keys for it and holds it. So one
		// opening at one relay is not to have the relays make keys and
		// hold ways for it thirty times, going round three of them, nor
		// many more times than the three of any way a node opens.
		let mut world = World::new();
		let path: Vec<_> = world.path().iter().cycle().take(30).copied().collect();
		world.tried(7, path);
		let held: Vec<usize> = world.relays.iter().map(Relayed::len).collect();
		let opened: usize = world
			.given
			.iter()
			.map(|given| {
				given
					.iter()
					.filter(|bytes| bytes.len() == onion::HELLO_LEN)
					.count()
			})
			.sum();
		assert!(
			held.iter().sum::<usize>() <= 8 && opened <= 8,
			"one opening had the relays hold {:?} ways and answer {} openings",
			held,
			opened
		);
	}

	#[test]
	fn way_agrees_beside() {
		// Where keys are agreed beside, nothing of it is done as it is
		// asked for: a relay's answer to an opening, a relay's keys, and
		// what whoever opens the way agrees with a relay are each put by,
		// with nothing changed, made by whoever takes what is wanted, and
		// found made when what asked for them comes again. And a way is
		// opened with a key that was made ready.
		let made = |bench: &mut Bench, now: u64| {
			let wanted = bench.take_wanted();
			assert_eq!(wanted.len(), 1);
			bench.made(wanted.into_iter().map(onion::Work::made).collect(), now);
		};
		let (id, keys) = relay_of(92, 0);
		let mut relay = Relayed::new(Limits::default());
		let mut bench = Bench::new();
		bench.beside();
		let mut certs = Certs::new();
		assert_eq!(certs.bench.keys_wanted(), 0);
		certs.bench.beside();
		assert!(certs.bench.keys_wanted() > 1);
		let ready = crate::mlkem::keygen(&[9; 64]);
		certs.bench.stock(vec![ready.clone()]);
		let path = vec![(id, at(1))];
		let (mut way, open) = Way::begin(41, path, Purpose::Send, (&[70; 96], &mut certs), 0);
		assert_eq!(open.bytes[..crate::mlkem::EK_LEN], *ready.public_key());
		// The relay's answer.
		let opened = |relay: &mut Relayed, bench: &mut Bench| {
			relay.open(
				(&keys, bench),
				at(ME),
				(41, open.count),
				&open.bytes,
				&[1; 32],
				false,
				0,
			)
		};
		assert_eq!(opened(&mut relay, &mut bench), None);
		assert!(relay.is_empty());
		made(&mut bench, 0);
		let answer = opened(&mut relay, &mut bench).unwrap();
		assert!(relay.len() == 1 && bench.take_wanted().is_empty());
		// What whoever opens the way agrees: its certificate checked, and
		// the keys made.
		let with = &[71; 96];
		assert_eq!(
			way.opened(&answer.bytes, (with, &mut certs), 5),
			Came::Later
		);
		assert!(way.unanswered() && certs.is_empty());
		made(&mut certs.bench, 5);
		assert_eq!(
			way.opened(&answer.bytes, (with, &mut certs), 5),
			Came::Ready
		);
		assert!(!way.unanswered() && certs.len() == 1);
		// The relay's keys, of the first thing said to it: which comes
		// again, and is then said, once.
		let step = way.say(b"first").unwrap();
		let forward = |relay: &mut Relayed, bench: &mut Bench, bytes: Vec<u8>| {
			relay.forward((Some(&keys), bench), at(ME), 41, step.count, bytes, 77, 6)
		};
		let Out::Later(bytes) = forward(&mut relay, &mut bench, step.bytes.clone()) else {
			panic!("not put by");
		};
		assert_eq!(bytes, step.bytes);
		made(&mut bench, 6);
		let said = forward(&mut relay, &mut bench, bytes);
		assert!(
			matches!(&said, Out::Said { said, .. } if said == b"first"),
			"{:?}",
			said
		);
		assert_eq!(
			forward(&mut relay, &mut bench, step.bytes.clone()),
			Out::Nothing
		);
		assert!(bench.take_wanted().is_empty());
	}

	#[test]
	fn way_opens_limited() {
		// A host that is not a relay of the list opens only so many ways
		// through a relay in a second; and a relay holds so many of one
		// host.
		let key = relay_of(1, 0).1;
		let mut relay = Relayed::new(Limits {
			most: 100,
			each_host: 10,
			idle: 60_000,
			opens: 8,
			..Limits::default()
		});
		let hello = |n: u8| onion::Opening::new(&[n; 96], 0).hello().to_vec();
		let opens = (0..9u8).filter(|n| {
			relay
				.open(
					(&key, &mut Bench::new()),
					at(5),
					(u64::from(*n), FARTHEST),
					&hello(*n),
					&[0; 32],
					false,
					0,
				)
				.is_some()
		});
		assert_eq!(opens.count(), 8);
		assert!(
			relay
				.open(
					(&key, &mut Bench::new()),
					at(5),
					(50, FARTHEST),
					&hello(50),
					&[0; 32],
					true,
					0
				)
				.is_some()
		);
		assert!(
			relay
				.open(
					(&key, &mut Bench::new()),
					at(5),
					(51, FARTHEST),
					&hello(51),
					&[0; 32],
					false,
					1000
				)
				.is_some()
		);
		// The ways of a relay of the list at that address are not the
		// host's: it has nine, and may have one more, and then none.
		let mut open = |circuit: u8, listed: bool| {
			let from = (&key, &mut Bench::new());
			let hello = hello(circuit);
			let opened = relay.open(
				from,
				at(5),
				(circuit.into(), FARTHEST),
				&hello,
				&[0; 32],
				listed,
				1000,
			);
			opened.is_some()
		};
		assert!(open(52, false));
		assert!(!open(53, false));
		// The relay of the list is held to no number: but a way that is open
		// is not opened again.
		assert!(open(53, true));
		assert!(!open(53, true));
	}

	#[test]
	fn way_room_made() {
		// A relay that holds as many ways as it may has room all the
		// same for a host that has fewer than the host that has the
		// most: the way of that host's that it is longest since anything
		// passed along is let go for it. A host that has as many as any
		// is not made room for.
		let key = relay_of(1, 0).1;
		let mut relay = Relayed::new(Limits {
			most: 6,
			each_host: 10,
			idle: 60_000,
			opens: 100,
			..Limits::default()
		});
		let hello = |n: u8| onion::Opening::new(&[n; 96], 0).hello().to_vec();
		let open = |relay: &mut Relayed, host: u8, circuit: u8, now: u64| {
			let from = (&key, &mut Bench::new());
			let hello = hello(circuit);
			let opened = relay.open(
				from,
				at(host),
				(circuit.into(), FARTHEST),
				&hello,
				&[0; 32],
				false,
				now,
			);
			opened.is_some()
		};
		// Four of one host, the first of them the oldest, and two of
		// another.
		for circuit in 0..4 {
			assert!(open(&mut relay, 5, circuit, 10 + u64::from(circuit)));
		}
		assert!(open(&mut relay, 6, 10, 20) && open(&mut relay, 6, 11, 21));
		assert_eq!(relay.len(), 6);
		let has = |relay: &mut Relayed, host: u8, circuit: u64| {
			relay.of_before(at(host), circuit).is_some()
		};
		// A third host: of the host with four, its youngest way makes room,
		// none of them having its keys ([`super::Held`]).
		assert!(open(&mut relay, 7, 20, 30));
		assert_eq!(relay.len(), 6);
		assert!(!has(&mut relay, 5, 3) && has(&mut relay, 5, 0) && has(&mut relay, 7, 20));
		// The host with two, which would then have as many as the host with
		// three: that one's youngest goes. And so by turns: none keeps its
		// place by opening first.
		assert!(open(&mut relay, 6, 12, 31));
		assert!(!has(&mut relay, 5, 2));
		assert!(open(&mut relay, 5, 4, 32));
		assert!(!has(&mut relay, 6, 12));
		// But not one that would then have more than any other: of itself.
		assert!(!open(&mut relay, 5, 5, 33));
		assert_eq!(relay.len(), 6);
		// A host that has none has room, of the host that has the most.
		assert!(open(&mut relay, 8, 30, 34));
		assert!(!has(&mut relay, 5, 4) && has(&mut relay, 5, 1));
		assert_eq!(relay.len(), 6);
		// What is let go, for want of use or because whoever is before
		// says so, is found by nothing after.
		assert!(relay.close(at(6), 10).is_none());
		assert!(!has(&mut relay, 6, 10) && relay.len() == 5);
		assert_eq!(relay.held.count(&super::holder(at(6), false)), 1);
		relay.prune(60_040);
		assert!(relay.is_empty() && relay.held.is_empty() && relay.onward.is_empty());
	}

	#[test]
	fn way_in_use_not_let_go_for_ways_one_host_opens_by_many_relays() {
		// A wallet is reached at a relay, by a way that comes to it through
		// a relay of the list: the relay has the keys, and the wallet says
		// along it that it is there, every half a minute. One host then
		// opens as many ways as it may at each of four relays of the list
		// (four at each, here), that one among them, and has them all go
		// on to the relay: which sees the four relays before it and holds
		// them to no number, so that the one host has all its ways but the
		// wallet's. Nothing is ever said along them, and each is newer than
		// what the wallet last said. The wallet's way is not the one let
		// go for the next of them: when the wallet next says that it is
		// there, the relay hears it.
		let (id, key) = relay_of(1, 0);
		let mut relay = Relayed::new(Limits {
			most: 16,
			each_host: 4,
			..Limits::default()
		});
		let mut certs = Certs::new();
		let path = vec![(id, at(1))];
		let begun = Way::begin(7, path, Purpose::Session, (&[50; 96], &mut certs), 0);
		let (mut way, step) = begun;
		let opened = relay.open(
			(&key, &mut Bench::new()),
			at(2),
			(step.circuit, step.count),
			&step.bytes,
			&[9; 32],
			true,
			0,
		);
		let answer = opened.expect("the wallet's way is opened").bytes;
		assert_eq!(way.opened(&answer, (&[51; 96], &mut certs), 0), Came::Ready);
		let there = |way: &mut Way, relay: &mut Relayed, now: u64| {
			let step = way.say(&[PING]).expect("the way is open");
			let keys = (Some(&key), &mut Bench::new());
			relay.forward(keys, at(2), step.circuit, step.count, step.bytes, 1, now)
		};
		// The keys, with the first thing said: and the relay's answer.
		let Out::Said { way: known_by, .. } = there(&mut way, &mut relay, 0) else {
			panic!("the relay has not the keys");
		};
		let back = relay.say(known_by, &[PONG], 0).unwrap();
		let came = way.back(back.count, &back.bytes, (&[52; 96], &mut certs), 0);
		assert_eq!(came, Came::Said(vec![PONG]));
		// Half a minute on, it is there yet.
		let heard = there(&mut way, &mut relay, 30_000);
		assert!(matches!(heard, Out::Said { .. }), "{:?}", heard);
		// The one host's ways, through the four relays: fifteen have the
		// relay hold as many as it may, and the sixteenth is one more.
		let hello = |n: u8| onion::Opening::new(&[n; 96], 0).hello().to_vec();
		for n in 0..16u8 {
			relay.open(
				(&key, &mut Bench::new()),
				at(2 + n % 4),
				(100 + u64::from(n), FARTHEST),
				&hello(n),
				&[n; 32],
				true,
				31_000 + 100 * u64::from(n),
			);
		}
		let heard = there(&mut way, &mut relay, 60_000);
		assert!(
			matches!(heard, Out::Said { .. }),
			"the way that a wallet is reached by, which said that it is there half a minute ago, was let go for the ways of one host that came through four relays and never said anything: the relay holds {} ways, let {} go to make room, and of the wallet's being there yet it hears {:?}",
			relay.len(),
			relay.evicted(),
			heard
		);
	}

	/// `way`, which came to `relay` from the neighbour `from`, says along
	/// it at `now` that whoever opened it is there: what the relay, of the
	/// keys `key`, makes of that.
	fn there(
		way: &mut Way,
		relay: &mut Relayed,
		key: &Handshakes,
		from: SocketAddr,
		now: u64,
	) -> Out {
		let step = way.say(&[PING]).expect("the way is open");
		let keys = (Some(key), &mut Bench::new());
		relay.forward(keys, from, step.circuit, step.count, step.bytes, 1, now)
	}

	/// Opens a way that ends at `relay`, which is at the host 1 and of the
	/// id and keys `of`, as it comes to it from the relay of the list at
	/// `from`, known between the two as `circuit`, at `now`: and gives the
	/// relay its keys, with the first thing said along it, which the relay
	/// answers. A way as good as any that a wallet has: or none, if the
	/// relay does not open it.
	fn keyed(
		relay: &mut Relayed,
		(id, key): (&Digest, &Handshakes),
		(from, circuit): (SocketAddr, u64),
		now: u64,
	) -> Option<Way> {
		let mut certs = Certs::new();
		let chance = [circuit as u8; 96];
		let begun = Way::begin(
			circuit,
			vec![(*id, at(1))],
			Purpose::Session,
			(&chance, &mut certs),
			0,
		);
		let (mut way, step) = begun;
		let opened = relay.open(
			(key, &mut Bench::new()),
			from,
			(step.circuit, step.count),
			&step.bytes,
			&[circuit as u8; 32],
			true,
			now,
		);
		let answer = opened?.bytes;
		assert_eq!(way.opened(&answer, (&chance, &mut certs), 0), Came::Ready);
		let Out::Said { way: known_by, .. } = there(&mut way, relay, key, from, now) else {
			panic!("the relay has not the keys");
		};
		let back = relay.say(known_by, &[PONG], now).expect("it answers");
		let came = way.back(back.count, &back.bytes, (&chance, &mut certs), 0);
		assert_eq!(came, Came::Said(vec![PONG]));
		Some(way)
	}

	/// One host's ways to `relay`, through the four relays of the list at
	/// the hosts 2 to 5: fifteen, opened one after another from `now` on,
	/// each with its keys and answered, as [`keyed`] opens them. Those of
	/// them that the relay opened, with the neighbour that each came
	/// from.
	fn crowd(relay: &mut Relayed, of: (&Digest, &Handshakes), now: u64) -> Vec<(SocketAddr, Way)> {
		let way = |n: u8| {
			let from = at(2 + n % 4);
			let known = (from, 100 + u64::from(n));
			Some((from, keyed(relay, of, known, now + 100 * u64::from(n))?))
		};
		(0..15u8).filter_map(way).collect()
	}

	#[test]
	fn way_in_use_not_let_go_for_newer_ways_that_one_host_keeps_fresh() {
		// A wallet is reached at a relay, by a way that came to it through
		// a relay of the list, and says along it that it is there, every
		// half a minute. One host then opens ways at each of four relays
		// of the list, that one among them, and has them all go on to the
		// relay, which holds the four to no number: and it does with each
		// what a wallet does, so that the relay has the keys of every one
		// and has answered along it. A second before the wallet is next to
		// speak, the host says something along each of its ways, which
		// costs it a datagram: so each was heard of later than the
		// wallet's. Then it opens one more. That the wallet's way is the
		// one that it is longest since anything passed along is the host's
		// doing, and no reason to let it go: it is older than all of the
		// host's, and as much was said along it. The wallet is heard yet.
		let (id, key) = relay_of(1, 0);
		let mut relay = Relayed::new(Limits {
			most: 16,
			each_host: 4,
			..Limits::default()
		});
		let wallet = keyed(&mut relay, (&id, &key), (at(2), 7), 0);
		let mut wallet = wallet.expect("the wallet's way is opened");
		let heard = there(&mut wallet, &mut relay, &key, at(2), 30_000);
		assert!(matches!(heard, Out::Said { .. }), "{:?}", heard);
		let mut crowd = crowd(&mut relay, (&id, &key), 31_000);
		for (from, way) in &mut crowd {
			there(way, &mut relay, &key, *from, 59_000);
		}
		// One more, through the relay that the fewest of them came by.
		let hello = onion::Opening::new(&[200; 96], 0).hello().to_vec();
		relay.open(
			(&key, &mut Bench::new()),
			at(5),
			(200, FARTHEST),
			&hello,
			&[200; 32],
			true,
			59_500,
		);
		let heard = there(&mut wallet, &mut relay, &key, at(2), 60_000);
		assert!(
			matches!(heard, Out::Said { .. }),
			"the way that a wallet is reached by, which has its keys and is the oldest that the relay holds, was let go for one more way of a host that had said something along each of its fifteen a second before: the relay holds {} ways, let {} go to make room, and of the wallet's being there yet it hears {:?}",
			relay.len(),
			relay.evicted(),
			heard
		);
	}

	#[test]
	fn way_that_passes_on_not_let_go_for_newer_ways_that_one_host_keeps_fresh() {
		// The same, of a way that does not end at the relay: a wallet's
		// way came to it through a relay of the list and goes on from it
		// to another, where the wallet is reached. Nothing is ever said
		// to this relay along it after its keys, and nothing is held for
		// it here: what the wallet says passes, every half a minute, and
		// what is answered passes back. The one host's ways end at the
		// relay, are spoken along to it a second before the wallet next
		// speaks, and one more is opened. The way that passes on is not
		// the one let go: what the wallet says next passes on yet.
		let (id, key) = relay_of(1, 0);
		let (next_id, next_key) = relay_of(2, 0);
		let mut relay = Relayed::new(Limits {
			most: 16,
			each_host: 4,
			..Limits::default()
		});
		let mut next = Relayed::new(Limits::default());
		let mut certs = Certs::new();
		let path = vec![(id, at(1)), (next_id, at(9))];
		let begun = Way::begin(7, path, Purpose::Session, (&[50; 96], &mut certs), 0);
		let (mut way, step) = begun;
		let opened = relay.open(
			(&key, &mut Bench::new()),
			at(2),
			(step.circuit, step.count),
			&step.bytes,
			&[9; 32],
			true,
			0,
		);
		let answer = opened.expect("the wallet's way is opened").bytes;
		let Came::Step(step) = way.opened(&answer, (&[51; 96], &mut certs), 0) else {
			panic!("the way is to go on");
		};
		// On to the next relay, which answers: and its answer back.
		let passed = |relay: &mut Relayed, step: Step, now: u64| {
			let keys = (Some(&key), &mut Bench::new());
			relay.forward(keys, at(2), step.circuit, step.count, step.bytes, 77, now)
		};
		let Out::Step(on) = passed(&mut relay, step, 0) else {
			panic!("the relay goes not on");
		};
		assert_eq!((on.kind, on.to), (OPEN, at(9)));
		let opened = next.open(
			(&next_key, &mut Bench::new()),
			at(1),
			(on.circuit, on.count),
			&on.bytes,
			&[8; 32],
			true,
			0,
		);
		let answer = opened.expect("the next relay opens it");
		let back = relay.opened(at(9), answer.circuit, &answer.bytes, 0);
		let back = back.expect("the answer is said back");
		let came = way.back(back.count, &back.bytes, (&[52; 96], &mut certs), 0);
		assert_eq!(came, Came::Ready);
		// The keys of the next relay, with the first thing said: which
		// passes here, and is answered through here.
		let step = way.say(&[PING]).expect("the way is open");
		let Out::Step(on) = passed(&mut relay, step, 0) else {
			panic!("what the wallet says passes not");
		};
		let keys = (Some(&next_key), &mut Bench::new());
		let said = next.forward(keys, at(1), on.circuit, on.count, on.bytes, 1, 0);
		let Out::Said { way: known_by, .. } = said else {
			panic!("the next relay has not the keys");
		};
		let pong = next.say(known_by, &[PONG], 0).expect("it answers");
		let back = relay.back(at(9), pong.circuit, pong.count, pong.bytes, 0);
		let back = back.expect("the answer passes back");
		let came = way.back(back.count, &back.bytes, (&[53; 96], &mut certs), 0);
		assert_eq!(came, Came::Said(vec![PONG]));
		// Half a minute on, the wallet is there yet.
		let step = way.say(&[PING]).expect("the way is open");
		let on = passed(&mut relay, step, 30_000);
		assert!(matches!(on, Out::Step(_)), "{:?}", on);
		// The one host's ways, each spoken along a second before the
		// wallet next speaks: and one more.
		let mut crowd = crowd(&mut relay, (&id, &key), 31_000);
		for (from, way) in &mut crowd {
			there(way, &mut relay, &key, *from, 59_000);
		}
		let hello = onion::Opening::new(&[200; 96], 0).hello().to_vec();
		relay.open(
			(&key, &mut Bench::new()),
			at(5),
			(200, FARTHEST),
			&hello,
			&[200; 32],
			true,
			59_500,
		);
		let step = way.say(&[PING]).expect("the way is open");
		let on = passed(&mut relay, step, 60_000);
		assert!(
			matches!(on, Out::Step(_)),
			"a way that passes through the relay on to where a wallet is reached, the oldest that the relay holds, was let go for one more way of a host that had said something along each of its fifteen a second before: the relay holds {} ways, let {} go to make room, and what the wallet says next comes to {:?}",
			relay.len(),
			relay.evicted(),
			on
		);
	}

	#[test]
	fn way_through_listed_relay_opened_at_a_relay_full_of_ways_never_keyed() {
		// One host opens as many ways as it may at each of four relays of
		// the list (four at each, here) and has them all go on to one
		// relay, which sees the four before it and holds them to no
		// number: so that it holds as many ways as it may, each through
		// one of the four, as many through each. The host does nothing
		// more with them: the relay never has the keys of one, and nothing
		// is said along any. A minute later, long after anyone who opens a
		// way would have given it up for not opening, a wallet's way comes
		// to the relay through one of the four. It is opened: that the
		// relay before it has as many ways here as any other is the one
		// host's doing, and there are sixteen ways here that are nobody's.
		let (id, key) = relay_of(1, 0);
		let mut relay = Relayed::new(Limits {
			most: 16,
			each_host: 4,
			..Limits::default()
		});
		let hello = |n: u8| onion::Opening::new(&[n; 96], 0).hello().to_vec();
		for n in 0..16u8 {
			relay.open(
				(&key, &mut Bench::new()),
				at(2 + n % 4),
				(100 + u64::from(n), FARTHEST),
				&hello(n),
				&[n; 32],
				true,
				100 * u64::from(n),
			);
		}
		let later = 60_000;
		assert!(later > 5 * crate::way::OPENING);
		let mut certs = Certs::new();
		let path = vec![(id, at(1))];
		let begun = Way::begin(7, path, Purpose::Session, (&[50; 96], &mut certs), 0);
		let (_, step) = begun;
		let opened = relay.open(
			(&key, &mut Bench::new()),
			at(2),
			(step.circuit, step.count),
			&step.bytes,
			&[9; 32],
			true,
			later,
		);
		assert!(
			opened.is_some(),
			"a wallet's way that came through a relay of the list was refused by a relay whose {} ways are all one host's, opened through four relays a minute ago and never given their keys: none was let go for it ({} let go)",
			relay.len(),
			relay.evicted()
		);
	}

	#[test]
	fn way_of_a_node_beside_a_listed_relay_not_held_to_what_the_relay_brings() {
		// A relay of the list brings to another the ways of everybody
		// that pass through it, and is held to no number of them. At its
		// address, at another port, is a node that is no relay of the
		// list: its keeper's own wallet, or another behind the same
		// address. That node opens a way at the other relay, its first:
		// it is opened. What the relay beside it brought, in all or in
		// that second, is not the node's, and is not counted as its own.
		let key = relay_of(1, 0).1;
		let mut relay = Relayed::new(Limits {
			most: 100,
			each_host: 4,
			opens: 8,
			..Limits::default()
		});
		let hello = |n: u8| onion::Opening::new(&[n; 96], 0).hello().to_vec();
		let open = |relay: &mut Relayed, from: SocketAddr, n: u8, listed: bool, now: u64| {
			let keys = (&key, &mut Bench::new());
			let known = (u64::from(n), FARTHEST);
			let opened = relay.open(keys, from, known, &hello(n), &[n; 32], listed, now);
			opened.is_some()
		};
		let beside = SocketAddr::new(at(2).ip(), 4000);
		// As many ways through the relay of the list as one host may
		// have.
		for n in 0..4 {
			open(&mut relay, at(2), n, true, 0);
		}
		assert!(
			open(&mut relay, beside, 50, false, 5_000),
			"the first way of a node that is at the address of a relay of the list was refused: the relay brought {} ways, which are counted as the node's",
			relay.len()
		);
		// And as many openings through it in one second as one host may
		// make.
		for n in 10..18 {
			open(&mut relay, at(2), n, true, 10_000);
		}
		assert!(
			open(&mut relay, beside, 51, false, 10_500),
			"the second way of a node that is at the address of a relay of the list was refused in a second in which the relay brought eight openings, which are counted as the node's"
		);
	}

	#[test]
	fn way_full_relay_refuses_openings_without_looking_through_ways() {
		// A relay that holds as many ways as it may, which came through
		// ten relays of the list, as many through each: as whoever opens
		// ways at many relays, all on to one, has it hold them. And a host
		// that is not of the list, which has opened as many ways this
		// second as it may. Each opening more of that host's is refused:
		// and at no cost, for it may send as many as it likes. The relay
		// does not go through the ways that it holds to say so, of which
		// there are very many, and all of them one party's that would
		// have it spend its time looking.
		let key = relay_of(1, 0).1;
		let limits = Limits::default();
		let mut relay = Relayed::new(limits);
		let each = limits.most as u64 / 10;
		for host in 1..=10u8 {
			for circuit in 0..each {
				relay.hold_blank((at(host), circuit), 0);
			}
		}
		assert_eq!(relay.len(), limits.most);
		let hello = onion::Opening::new(&[1; 96], 0).hello().to_vec();
		let open = |relay: &mut Relayed, circuit: u64| {
			let from = (&key, &mut Bench::new());
			let opened = relay.open(
				from,
				at(50),
				(circuit, FARTHEST),
				&hello,
				&[0; 32],
				false,
				0,
			);
			opened.is_some()
		};
		// As many as it may open in a second, each made room for.
		let opens = limits.opens as u64;
		assert!((0..opens).all(|circuit| open(&mut relay, circuit)));
		assert_eq!(relay.len(), limits.most);
		// And five hundred more in that second, none of which is opened:
		// what a peer sends in a second with no trouble. A refusal looks
		// to the host and to the second, which is a few lookups: a tenth
		// of a millisecond each is hundreds of times that.
		let began = std::time::Instant::now();
		let opened = (opens..opens + 500)
			.filter(|circuit| open(&mut relay, *circuit))
			.count();
		let took = began.elapsed();
		assert_eq!(opened, 0);
		assert_eq!(relay.len(), limits.most);
		assert!(
			took < std::time::Duration::from_millis(50),
			"500 openings over the limit of a second, each refused, took {:?} of a full relay",
			took
		);
	}

	/// A relay that holds as many ways as it may, which came through ten
	/// relays of the list (the hosts 1 to 10), as many through each: as
	/// whoever opens ways at many relays, all on to one, has it hold
	/// them.
	fn full_of_one_party(limits: Limits) -> Relayed {
		let mut relay = Relayed::new(limits);
		let each = limits.most as u64 / 10;
		for host in 1..=10u8 {
			for circuit in 0..each {
				relay.hold_blank((at(host), circuit), 0);
			}
		}
		assert_eq!(relay.len(), limits.most);
		relay
	}

	#[test]
	fn way_full_relay_looks_not_through_ways_for_what_is_no_hello() {
		// A relay that holds as many ways as it may, all one party's. And
		// a host that is not of the list, which has opened nothing this
		// second: what it sends as openings are no hellos, a single byte
		// each, or as long as a hello and nothing that keys are agreed
		// of. None is opened, so none is counted against what the host
		// may open in a second, however many come: and it may send as
		// many as it likes, each in one small datagram. Each is refused
		// at no more cost than one that is over that number: the relay
		// does not go through the ways that it holds for any of them.
		let key = relay_of(1, 0).1;
		let limits = Limits::default();
		let mut relay = full_of_one_party(limits);
		let short = vec![1u8];
		let long = vec![0xff; onion::HELLO_LEN];
		assert!(onion::answer(&key, &short, &[0; 32]).is_none());
		assert!(onion::answer(&key, &long, &[0; 32]).is_none());
		let began = std::time::Instant::now();
		let opened = (0..500u64)
			.filter(|circuit| {
				let hello = [&short, &long][(circuit % 2) as usize];
				let from = (&key, &mut Bench::new());
				let opened = relay.open(
					from,
					at(50),
					(*circuit, FARTHEST),
					hello,
					&[0; 32],
					false,
					0,
				);
				opened.is_some()
			})
			.count();
		let took = began.elapsed();
		assert_eq!(opened, 0);
		assert_eq!(relay.len(), limits.most);
		// (What is no hello is seen to be none in a few thousandths of a
		// millisecond: a tenth of a millisecond each is many times that.)
		assert!(
			took < std::time::Duration::from_millis(50),
			"500 openings that are no hellos, of a host that opened nothing this second, each refused, took {:?} of a full relay",
			took
		);
	}

	/// How long `relay` takes to open `many` ways for each of `hosts`, in
	/// one second, each known by a number of its own: all are opened.
	fn opening_takes(
		relay: &mut Relayed,
		hosts: &[SocketAddr],
		many: u64,
		listed: bool,
	) -> std::time::Duration {
		let key = relay_of(1, 0).1;
		let hello = onion::Opening::new(&[1; 96], 0).hello().to_vec();
		let began = std::time::Instant::now();
		for host in hosts {
			for circuit in 0..many {
				let from = (&key, &mut Bench::new());
				let opened = relay.open(
					from,
					*host,
					(1_000_000 + circuit, FARTHEST),
					&hello,
					&[0; 32],
					listed,
					0,
				);
				assert!(opened.is_some(), "a way of {} is not opened", host);
			}
		}
		began.elapsed()
	}

	#[test]
	fn way_full_relay_makes_room_for_ways_from_a_listed_relay_without_looking_through_ways() {
		// A relay that holds as many ways as it may, all one party's. And
		// ways that come on to it from a relay of the list that it holds
		// none through yet: as most ways come to a relay, a wallet's
		// among them, and as that party's come when it has them go on
		// from one relay more. A relay of the list is held to no number
		// in a second, so each is made room for, and opened. Making room
		// costs little more than opening a way where there is room: the
		// relay does not go through the ways that it holds for each, of
		// which there are very many, with all else that the node does
		// waiting.
		let limits = Limits::default();
		let from = [at(11)];
		// (Where there is room: what the agreeing of keys takes, which
		// is the same for both.)
		let mut roomy = Relayed::new(limits);
		let plain = opening_takes(&mut roomy, &from, 200, true);
		let mut relay = full_of_one_party(limits);
		let took = opening_takes(&mut relay, &from, 200, true);
		assert_eq!(relay.len(), limits.most);
		assert_eq!(relay.evicted(), 200);
		assert!(
			took < plain * 3 + std::time::Duration::from_millis(20),
			"200 ways that came on from a relay of the list were opened in {:?} by a full relay, each made room for: and in {:?} by one that has room",
			took,
			plain
		);
	}

	#[test]
	fn way_full_relay_makes_room_for_many_hosts_without_looking_through_ways() {
		// A relay that holds as many ways as it may, all one party's. And
		// fifty hosts that are not of the list, each of which opens four
		// ways in a second: half of what one host may. As many wallets
		// do at a busy time, and as that party does from as many
		// addresses, of which it has more than these already. None is
		// over its number, so each is made room for, and opened. Making
		// room costs little more than opening a way where there is room:
		// the relay does not go through the ways that it holds for each.
		let limits = Limits::default();
		assert!(limits.opens >= 4);
		let hosts: Vec<SocketAddr> = (50..100u8).map(at).collect();
		let mut roomy = Relayed::new(limits);
		let plain = opening_takes(&mut roomy, &hosts, 4, false);
		let mut relay = full_of_one_party(limits);
		let took = opening_takes(&mut relay, &hosts, 4, false);
		assert_eq!(relay.len(), limits.most);
		assert_eq!(relay.evicted(), 200);
		assert!(
			took < plain * 3 + std::time::Duration::from_millis(20),
			"200 ways of fifty hosts, four of each in a second, were opened in {:?} by a full relay, each made room for: and in {:?} by one that has room",
			took,
			plain
		);
	}

	#[test]
	fn way_allowance() {
		// No more passes along a way than may: so much at once, and so
		// much more with time, each way by itself. What is over falls.
		let limits = Limits {
			rate: 1000,
			burst: 5000,
			..Limits::default()
		};
		let mut allowance = super::Allowance::full(&limits, 10_000);
		assert!(allowance.passes(&limits, 3000, 10_000));
		assert!(!allowance.passes(&limits, 3000, 10_000));
		assert!(allowance.passes(&limits, 2000, 10_000));
		assert!(!allowance.passes(&limits, 1, 10_000));
		// A thousand bytes a second: and never more than at once.
		assert!(!allowance.passes(&limits, 501, 10_500));
		assert!(allowance.passes(&limits, 500, 10_500));
		assert!(!allowance.passes(&limits, 5001, 100_000));
		assert!(allowance.passes(&limits, 5000, 100_000));
		// (Time too short to add a byte is not lost.)
		let slow = Limits { rate: 1, ..limits };
		let mut allowance = super::Allowance { left: 0, at: 0 };
		assert!(!allowance.passes(&slow, 1, 999));
		assert!(allowance.passes(&slow, 1, 1000));

		// Along a way: what is said passes its first relay until what
		// may pass at once is spent, and no longer; and what comes back
		// passes still.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		let step = way.say(b"first").unwrap();
		let (known_by, _) = world.carry(at(ME), step).1.unwrap();
		let length = way.say(b"so long").unwrap().bytes.len() as u64;
		let most = super::DEFAULT_BURST / length;
		let mut passed = 0;
		for _ in 0..most + 10 {
			let step = way.say(b"again").unwrap();
			passed += u64::from(world.carry(at(ME), step).1.is_some());
		}
		assert!(passed < most && passed > most - 64, "{} {}", passed, most);
		let step = way.say(b"no more").unwrap();
		assert!(world.carry(at(ME), step).1.is_none());
		let step = world.relays[2].say(known_by, b"back", 0).unwrap();
		let came = world.carry(at(3), step).0.unwrap();
		assert_eq!(world.back(&mut way, &came), Came::Said(b"back".to_vec()));
		// The relays after the first were given none of what fell.
		assert!(world.given[1].len() as u64 <= passed + 8);
	}

	#[test]
	fn way_last_relay_count_says_nothing_of_what_went_before() {
		// Two ways through the same two relays, one of which says it is
		// there five times more than the other, go on to a third: the
		// counts that the third has of what came to it are not five apart,
		// nor of the relays before it: they tell it nothing of how much went
		// along the way before it was on it, nor how far along the way it
		// is; and are nothing that the first relay, which counted what
		// passed it, can know it by.
		let mut world = World::new();
		let path = world.path();
		let counts: Vec<u64> = [0u8, 5]
			.iter()
			.map(|pings| {
				let mut way = world.open(10 + u64::from(*pings), path[..2].to_vec());
				for _ in 0..*pings {
					let step = way.say(&[PING]).unwrap();
					assert!(world.carry(at(ME), step).1.is_some());
				}
				let mut certs = std::mem::take(&mut world.certs);
				let step = way.extend(path[2], (&[60; 96], &mut certs), 0).unwrap();
				let came = world.carry(at(ME), step).0.expect("it went on");
				let next = way.back(came.count, &came.bytes, (&[61; 96], &mut certs), 0);
				world.certs = certs;
				assert_eq!(next, Came::Ready);
				let step = way.say(&[PING]).unwrap();
				let (known_by, _) = world.carry(at(ME), step).1.expect("it comes there");
				world.relays[2].through[&known_by].out
			})
			.collect();
		assert_ne!(
			counts[1].abs_diff(counts[0]),
			5,
			"the last relay's count is of how much went before it was on the way"
		);
		assert!(counts.iter().all(|count| *count > 64), "{:?}", counts);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn way_opening_count_says_nothing_of_how_long_the_way_was_kept() {
		// Two ways through the same two relays, as a wallet keeps to spare:
		// the last relay of one answers that it is there five times more
		// than that of the other, as it does of a way that was kept so much
		// longer. Each goes on to a third, as when the wallet pays. What the
		// opening tells the third (its count) is after which block it is to
		// begin what it says back, and no more: the place in that block is
		// the same of both. Or the relay that a wallet is paid at knows by
		// it how long the way was kept before, to half a minute: and so two
		// ways that were begun at one time for one wallet's.
		let mut world = World::new();
		let path = world.path();
		let places: Vec<u64> = [0u8, 5]
			.iter()
			.map(|pings| {
				let circuit = 10 + u64::from(*pings);
				let mut way = world.open(circuit, path[..2].to_vec());
				for _ in 0..*pings {
					let step = way.say(&[PING]).unwrap();
					let (known_by, _) = world.carry(at(ME), step).1.expect("it comes there");
					let step = world.relays[1].say(known_by, &[PONG], 0).unwrap();
					let came = world.carry(at(2), step).0.unwrap();
					assert_eq!(world.back(&mut way, &came), Came::Said(vec![PONG]));
				}
				let step = way
					.extend(path[2], (&[60; 96], &mut world.certs), 0)
					.unwrap();
				// As it comes to the first, and to the second: which opens
				// the way at the third.
				let keys = (Some(&world.keys[0].1), &mut Bench::new());
				let (count, bytes) = (step.count, step.bytes);
				let Out::Step(into) =
					world.relays[0].forward(keys, at(ME), circuit, count, bytes, 1, 0)
				else {
					panic!("not passed on");
				};
				let keys = (Some(&world.keys[1].1), &mut Bench::new());
				let (on, count, bytes) = (into.circuit, into.count, into.bytes);
				let Out::Step(opening) =
					world.relays[1].forward(keys, at(1), on, count, bytes, 2000 + circuit, 0)
				else {
					panic!("not gone on with");
				};
				assert_eq!((opening.to, opening.kind), (at(3), OPEN));
				// (Less the two bits of how far the way may go on.)
				(opening.count >> 2) & 63
			})
			.collect();
		assert_eq!(
			places[0], places[1],
			"the opening tells the next relay how many times the way's last said that it is there: {:?}",
			places
		);
	}

	#[test]
	fn way_middle_relay_peels_no_count_twice() {
		// The first relay of a way keeps something that it passed on to the
		// second, and sends it again, at once and after many more things
		// have passed: the second peels it once, and not again, with the
		// same stream. And what overtook another on the way passes all the
		// same.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		let first = |world: &mut World, step: Step| {
			let keys = (Some(&world.keys[0].1), &mut Bench::new());
			let (count, bytes) = (step.count, step.bytes);
			match world.relays[0].forward(keys, at(ME), 7, count, bytes, 1, 0) {
				Out::Step(step) => step,
				_ => panic!("not passed on"),
			}
		};
		let second = |world: &mut World, step: &Step| {
			let keys = (Some(&world.keys[1].1), &mut Bench::new());
			let (circuit, count, bytes) = (step.circuit, step.count, step.bytes.clone());
			world.relays[1].forward(keys, at(1), circuit, count, bytes, 1, 0)
		};
		let kept = first(&mut world, way.say(b"kept").unwrap());
		let other = first(&mut world, way.say(b"overtaken").unwrap());
		assert!(matches!(second(&mut world, &other), Out::Step(_)));
		assert!(
			matches!(second(&mut world, &kept), Out::Step(_)),
			"what was overtaken on the way did not pass"
		);
		assert!(matches!(second(&mut world, &kept), Out::Nothing));
		for round in 0..200u8 {
			let step = way.say(&[round; 8]).unwrap();
			assert!(world.carry(at(ME), step).1.is_some(), "{}", round);
		}
		assert!(
			matches!(second(&mut world, &kept), Out::Nothing),
			"what passed long before was peeled again with the same stream"
		);
	}

	#[test]
	fn way_middle_relay_covers_no_count_twice() {
		// The same, coming back: the last relay sends something back twice,
		// with one count, at once and long after. The second relay covers
		// it once, and not again.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		let step = way.say(&[PING]).unwrap();
		let (known_by, _) = world.carry(at(ME), step).1.unwrap();
		let said = world.relays[2].say(known_by, b"once", 0).unwrap();
		let back = |world: &mut World, step: &Step| {
			let (circuit, count, bytes) = (step.circuit, step.count, step.bytes.clone());
			world.relays[1].back(at(3), circuit, count, bytes, 0)
		};
		assert!(back(&mut world, &said).is_some());
		assert!(back(&mut world, &said).is_none(), "covered twice at once");
		for round in 0..200u8 {
			let step = world.relays[2].say(known_by, &[round; 8], 0).unwrap();
			let came = world.carry(at(3), step).0.unwrap();
			assert_eq!(world.back(&mut way, &came), Came::Said(vec![round; 8]));
		}
		assert!(
			back(&mut world, &said).is_none(),
			"what came back long before was covered again with the same stream"
		);
	}

	#[test]
	fn way_first_and_last_relays_learn_not_what_the_middle_moves_by() {
		// The first and the last relay of a way put together what they
		// hold: where each opening told the relay after to begin what it
		// says back, the hello that the first passed on to the middle one,
		// and the counts that passed them. What the middle relay moves
		// blocks by does not come out of where the openings began; and what
		// goes out is not moved alike with what comes back, so that the one
		// is no test of the other.
		let mut world = World::new();
		let path = world.path();
		let mut way = world.open(7, path);
		let blocks = 1u64 << (64 - onion::SLOT_BITS);
		let block = |count: u64| count >> onion::SLOT_BITS;
		let through = |world: &World, at: usize| {
			let way = world.relays[at].through.values().next().unwrap();
			(way.said, way.hop.offsets())
		};
		let ((after2, _), (_, (out2, back2))) = (through(&world, 0), through(&world, 1));
		let after3 = through(&world, 1).0;
		let hello = (world.given[1].iter())
			.find(|bytes| bytes.len() == onion::HELLO_LEN)
			.unwrap();
		let ek = crate::mlkem::EK_LEN;
		let base = u64::from(u32::from_le_bytes(hello[ek..ek + 4].try_into().unwrap()));
		let known = (block(after2) + 1 + onion::SPAN + blocks - block(after3)) % blocks;
		for guess in [known, (known + base) % blocks] {
			assert!(
				guess != out2 && guess != back2,
				"what the middle relay moves blocks by came of what the others hold"
			);
		}
		// Out: as it came to the middle, and went on from it.
		let keys = (Some(&world.keys[0].1), &mut Bench::new());
		let step = way.say(b"out").unwrap();
		let Out::Step(into) =
			world.relays[0].forward(keys, at(ME), 7, step.count, step.bytes, 1, 0)
		else {
			panic!("not passed on");
		};
		let keys = (Some(&world.keys[1].1), &mut Bench::new());
		let (circuit, bytes) = (into.circuit, into.bytes.clone());
		let Out::Step(onto) =
			world.relays[1].forward(keys, at(1), circuit, into.count, bytes, 1, 0)
		else {
			panic!("not passed on");
		};
		// Back: as it came to the middle, and went on from it.
		let step = way.say(&[PING]).unwrap();
		let (known_by, _) = world.carry(at(ME), step).1.unwrap();
		let said = world.relays[2].say(known_by, b"back", 0).unwrap();
		let (circuit, bytes) = (said.circuit, said.bytes.clone());
		let back = world.relays[1]
			.back(at(3), circuit, said.count, bytes, 0)
			.unwrap();
		let moved = |nearer: u64, further: u64| (block(nearer) + blocks - block(further)) % blocks;
		assert_ne!(
			moved(into.count, onto.count),
			moved(back.count, said.count),
			"what goes out and what comes back are moved alike"
		);
	}

	#[test]
	fn way_first_and_last_relays_tell_not_one_way_from_another_by_range() {
		// Two ways through the same three relays. The first and the last
		// would pair a stretch of each, by whether what the first sends on
		// is moved from what comes to the last by no more than the middle
		// relay moves a block ([`onion::SPAN`]). Of ways that are not one,
		// what comes to the last, and what the last says back, are apart
		// by less than that: so that a pair of ways that are not one is
		// moved by what is no further from the range than one that is.
		let mut world = World::new();
		let path = world.path();
		let blocks = 1u64 << (64 - onion::SLOT_BITS);
		let block = |count: u64| count >> onion::SLOT_BITS;
		let apart = |one: u64, other: u64| {
			let moved = (block(one) + blocks - block(other)) % blocks;
			moved.min(blocks - moved)
		};
		let mut seen = Vec::new();
		for circuit in [7, 8] {
			let mut way = world.open(circuit, path.clone());
			let keys = (Some(&world.keys[0].1), &mut Bench::new());
			let step = way.say(b"out").unwrap();
			let (count, bytes) = (step.count, step.bytes);
			let Out::Step(into) =
				world.relays[0].forward(keys, at(ME), circuit, count, bytes, 1, 0)
			else {
				panic!("not passed on");
			};
			let keys = (Some(&world.keys[1].1), &mut Bench::new());
			let (on, bytes) = (into.circuit, into.bytes.clone());
			let Out::Step(onto) = world.relays[1].forward(keys, at(1), on, into.count, bytes, 1, 0)
			else {
				panic!("not passed on");
			};
			let step = way.say(&[PING]).unwrap();
			let (known_by, _) = world.carry(at(ME), step).1.unwrap();
			let said = world.relays[2].say(known_by, b"back", 0).unwrap();
			seen.push((into.count, onto.count, said.count));
		}
		let ((_, in_a, back_a), (_, in_b, back_b)) = (seen[0], seen[1]);
		assert!(apart(in_a, in_b) < onion::SPAN, "{}", apart(in_a, in_b));
		assert!(
			apart(back_a, back_b) < onion::SPAN,
			"{}",
			apart(back_a, back_b)
		);
	}
}
