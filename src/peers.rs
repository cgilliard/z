//! The peers of the node: the other nodes it knows, and how it comes to
//! know them and to go on knowing them.
//!
//! A peer is a node that has shown that it receives what is sent to its
//! address, by sending back a cookie that was sent there (see `message`).
//! Until it has, nothing is sent to it but a short answer: an address is
//! easily put on a datagram by one who is not there. A cookie is the
//! hash, under a secret of this node, of the address it is sent to and of
//! the time, so that it can be checked when it comes back with nothing
//! kept in between.
//!
//! Besides the peers there are the addresses that may be of peers and
//! have not answered: those the node was told of when it started, those
//! that were peers when it last ran, those that a peer told it of, and
//! those that were peers and went quiet. They are tried now and then,
//! each less often the longer it has not answered.
//!
//! A node seeks only so many peers itself, and when it has them, tries
//! no more addresses but those it was told of when it started. It takes
//! many more that come to it. So however many nodes there are, there is
//! room among them for one that is new: were each to seek all it could
//! hold, all would be full, and a new one would be a peer to none. One
//! that was a peer and has not been seen for a long time is forgotten: it
//! is tried no more, and is taken out of the store.
//!
//! The cookie that goes with a HELLO is of a kind of its own, and only it
//! is taken back in the answer to one: so a node that came to this one
//! cannot pass for one that this node sought, with a cookie that it was
//! given for coming. And the HELLO that the node sends a peer that it has
//! already, to ask it for its peers or to begin with it again, has a
//! cookie of another kind still: its answer is taken from a peer, and
//! makes none. So one that came, and was sent such a HELLO, and is then
//! dropped, does not come back by answering it as one that the node
//! sought, ahead of those that the node would seek.
//!
//! A host that is banned is told nothing but the answer to a HELLO, which
//! any address is given: not of the peers, nor anything else. Nor is it
//! tried, though a peer tell of it. And however often a node asks for the
//! peers, it is told in a while of no more of them than a message holds:
//! the same ones, but for any that are peers no more.
//!
//! Addresses are IPv4 ones, and no others: what comes from another, or
//! tells of another, is passed over. An address costs something to have,
//! and addresses in many networks cost more: so no more than a few peers
//! are in one network, which is the 16 bits that an address begins with,
//! and of those that the node seeks, one. Whoever would be all the peers
//! of a node is to have addresses in as many networks as it seeks peers.
//! And the node seeks first the addresses that it has itself found a
//! node at before: those of nodes that came to it, and those that peers
//! told of, are sought only when there are not enough of the first.
//!
//! Two more things are done so that a node is not left with none but
//! the peers that one party would have it have. The peers that the node
//! sought and has had longest are its anchors: they are put in the store
//! as such, and when the node next starts they are sought before any
//! other, as that is when it has no peers and takes what it finds. And
//! when there is no room for a node that comes, and those that came
//! before are crowded in one network, the last of those to come makes
//! room for it, if the one that comes is from a network with fewer: so
//! the room for those that come is not all kept by whoever came first.
//!
//! Every second the node looks over them all (`tick`). An address that
//! is due is tried. A peer that has been quiet for a while is sent PING,
//! and one that does not answer several of those is a peer no more. A
//! PING that comes from a peer, with the cookie that the peer was last
//! given, shows that it is there as well as its answer to one would: so
//! of two peers it is the one whose turn comes first that sends them. And
//! every so often a peer is asked again for the peers that it knows.
//!
//! What is here takes a message, or the time, and says what is to be
//! sent. It sends nothing itself and has no clock, and so can be tried
//! without a network and without waiting.

use crate::blake3;
use crate::error::Error;
use crate::message::{ADDR_LEN, Cookie, Id, MAX_PEERS, Message, decode_addr, encode_addr};
use crate::random::{self, Rng};
use crate::store::{Store, Txn};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

// All the times here are in milliseconds.

/// The most peers that there are at once, unless another number is set.
pub const MAX_TABLE: usize = 1024;
/// The most peers that there are at once at one address, each at a port
/// of its own, unless another number is set: so that one machine does
/// not take the place of many.
pub const MAX_PER_HOST: usize = 2;
/// The most peers that there are at once in one network, unless another
/// number is set: so that whoever has the addresses of one network does
/// not take the place of many.
pub const MAX_PER_NETWORK: usize = 8;
/// The most addresses that are tried at once on the word of a peer
/// alone, unless another number is set.
pub const MAX_HEARD: usize = 1024;
/// How long a cookie is good for at the least: it is taken back for as
/// long again at the most.
pub const COOKIE_WINDOW: u64 = 60_000;
/// How long after an address is first tried it is tried again. Each time
/// after that it is twice as long, up to `RETRY_MOST`.
pub const RETRY_FIRST: u64 = 2_000;
pub const RETRY_MOST: u64 = 300_000;
/// How long a peer is quiet before it is sent PING, and how long after
/// one that is not answered the next is sent.
pub const PING_AFTER: u64 = 30_000;
pub const PING_AGAIN: u64 = 20_000;
/// How many PINGs a peer may leave unanswered. When as long again has
/// gone by after the last of them, it is a peer no more.
pub const PINGS: u32 = 3;
/// How often a peer is asked for the peers that it knows.
pub const ASK_EVERY: u64 = 300_000;
/// How often, at the most, it is put in the store that a peer was seen.
pub const SAVE_EVERY: u64 = 60_000;
/// How many anchors there are at the most.
pub const ANCHORS: usize = 2;
/// How long a node that this one sought has to answer a PING, once it
/// answered the HELLO and told of its peers, in milliseconds: a node holds
/// as a peer only one that has answered it as a peer ([`Peers::handle`]).
/// One that refused it, for want of room, tells of its peers at once and
/// answers no PING, and is a peer no more after this: and is tried again
/// no sooner than it would have been. (One that answers nothing at all, as
/// one that is busy does, is waited for as any peer is.)
pub const JOIN_WITHIN: u64 = 5_000;
/// How long one that came to this node holds its place, at the least,
/// in milliseconds, where those of a network or a host cannot be told
/// apart: after that, one that has no place there takes the place of
/// the one there that has held it longest ([`State::giving_way`]). So
/// the places of a network are shared by time, and not kept by coming
/// first.
pub const HELD_AT_LEAST: u64 = 300_000;
/// How long the peers that a node is told of when it asks are the same
/// ones: so that one that asks again and again, from one address or
/// many, is told of no more of them in that while than a message holds.
pub const TOLD_EVERY: u64 = ASK_EVERY;
/// How many times a node at one address is told of the peers in a while
/// ([`TOLD_EVERY`]), at the most: it asks once, and is asked once, in
/// each, and either may come twice where the while begins or ends. A
/// host is told as many times for each node that may be a peer at it.
pub const TOLD_EACH: u32 = 4;
/// How many hosts are counted in a while, at the most: past that, one
/// more is told of none.
const ANSWERED_MOST: usize = 65_536;

/// The table of the store that the peers are kept in, by their addresses.
const PEERS_TABLE: &str = "peers";
/// The table of the store that has what the node keeps of itself.
const NODE_TABLE: &str = "node";
const NODE_ID_KEY: &[u8] = b"id";
const ANCHORS_KEY: &[u8] = b"anchors";

/// The kinds of cookie. One of a kind is not taken for one of another.
/// What goes with a HELLO, and comes back in the answer to it.
const SOUGHT: u8 = 1;
/// What goes with any other message.
const GIVEN: u8 = 0;
/// What goes with a HELLO to one that is a peer already: its answer
/// makes no peer, and so neither one that the node sought.
const KEPT: u8 = 2;

/// The network that `addr` is in: the 16 bits that it begins with. None
/// for an address that is not of the networks that all can reach, one of
/// this machine or of the networks about it: how many peers are in one
/// of those is not kept down, as its addresses are not to be had by
/// whoever would have them.
fn network(addr: &SocketAddr) -> Option<[u8; 2]> {
	match addr.ip().to_canonical() {
		IpAddr::V4(ip) if !(ip.is_loopback() || ip.is_private() || ip.is_link_local()) => {
			Some([ip.octets()[0], ip.octets()[1]])
		}
		_ => None,
	}
}

/// The 16 bits that `addr` begins with, whatever network it is in.
fn group(addr: &SocketAddr) -> [u8; 2] {
	match addr.ip().to_canonical() {
		IpAddr::V4(ip) => [ip.octets()[0], ip.octets()[1]],
		IpAddr::V6(_) => [0; 2],
	}
}

/// Whether `addr` is an IPv4 address, the one kind that nodes are at.
fn is_v4(addr: &SocketAddr) -> bool {
	addr.ip().to_canonical().is_ipv4()
}

/// How far off an address is, of those that a node can be at
/// ([`usable`]): of this machine; of the networks about it, which only
/// those in them reach (the private ones, those of a link, and those of
/// a carrier's shared ones, which are behind its translation of
/// addresses, as are the ones set aside for the testing of networks);
/// or of the networks that all can reach. The nearer is the less.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Reach {
	Machine,
	Local,
	All,
}

/// How far off `addr` is: none, for an address that is not IPv4, or
/// that is of no network that a node is at (of this network, set aside
/// for writing of, or kept back).
fn reach(addr: &SocketAddr) -> Option<Reach> {
	let IpAddr::V4(ip) = addr.ip().to_canonical() else {
		return None;
	};
	let [a, b, c, _] = ip.octets();
	let shared = a == 100 && (64..128).contains(&b);
	let testing = a == 198 && (b & 0xfe) == 18;
	let kept_back = a == 0 || a >= 240 || (a, b, c) == (192, 0, 0);
	if ip.is_loopback() {
		Some(Reach::Machine)
	} else if kept_back || ip.is_documentation() {
		None
	} else if ip.is_private() || ip.is_link_local() || shared || testing {
		Some(Reach::Local)
	} else {
		Some(Reach::All)
	}
}

/// Whether `addr`, which the peer at `teller` tells of, is to be tried:
/// whether a node can be at it, and it is no nearer than the teller. A
/// peer of the networks that all can reach has no addresses of this
/// machine to tell of, nor of the networks about it, which it is not
/// in: one that tells of them would only have the node send to its own
/// machine and those about it, where it would not else. But a node of a
/// network of a few machines, or of one, as is tried, tells of the
/// others of it; and is itself known to be there, the node having heard
/// it.
fn heard_usable(addr: &SocketAddr, teller: &SocketAddr) -> bool {
	let near = |addr| reach(addr).unwrap_or(Reach::All);
	usable(addr) && reach(addr).is_some_and(|reach| reach >= near(teller))
}

/// Whether `addr` is one that a node can be at, and so is to be tried
/// when a peer tells of it: it is an IPv4 address, has a port, and is the
/// address of one machine.
fn usable(addr: &SocketAddr) -> bool {
	match addr.ip().to_canonical() {
		IpAddr::V4(ip) => {
			addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
		}
		IpAddr::V6(_) => false,
	}
}

/// What is known of a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
	/// What the node calls itself.
	pub id: Id,
	/// When it was last shown to be at its address, in milliseconds since
	/// the start of 1970.
	pub last_seen: u64,
	/// Whether this node has itself found it at its address, by seeking
	/// it there: now, or at any time before. One that only came to this
	/// node has not been.
	pub sought: bool,
}

/// A peer that has just shown itself to be at its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmed {
	pub addr: SocketAddr,
	pub peer: Peer,
	/// Whether it was not a peer until now.
	pub new: bool,
	/// Whether it asked for the peers that this node knows: as a node
	/// does that has just come to this one, and every so often after.
	/// One that is a peer already and asks may have been stopped and
	/// started again, which nothing else here shows.
	pub asking: bool,
}

/// What is to be done about a message that came in.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	/// The peer that the message showed to be at its address.
	pub confirmed: Option<Confirmed>,
	/// Whether that is to be put in the store: it is when the peer is
	/// new, and when it has not been for a while, if the store has room.
	pub save: bool,
	/// An address that was of a peer and is to be taken out of the store
	/// to make room: the one, of those that do not answer, that it is
	/// longest since it was seen.
	pub forget: Option<SocketAddr>,
	/// A peer that came to this node, and is a peer no more, so that
	/// there is room for the one that has now come.
	pub dropped: Option<(SocketAddr, Peer)>,
}

/// What is to be done now that some time has gone by.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tick {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	/// The peers that have not answered for too long, and are peers no
	/// more.
	pub dropped: Vec<(SocketAddr, Peer)>,
	/// The addresses that were of peers and have not been seen for so
	/// long that they are to be taken out of the store.
	pub forgotten: Vec<SocketAddr>,
	/// The anchors, if they are not what they were: the store is to
	/// have these, in the place of those it has.
	pub anchors: Option<Vec<SocketAddr>>,
}

/// How many peers there may be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
	/// The most peers that there are at once.
	pub live: usize,
	/// The most peers that the node seeks itself, of those. The rest are
	/// for nodes that come to it, and these are kept for the ones it
	/// seeks. Those it was told of when it started are peers whether
	/// there are as many or not.
	pub outbound: usize,
	/// The most peers that the store has at once.
	pub stored: usize,
	/// The most addresses that are tried at once on the word of a peer
	/// alone.
	pub unconfirmed: usize,
	/// The most peers that there are at once at one address, each at a
	/// port of its own, the most ports at one address that are tried
	/// at once on the word of a peer alone, and the most of one address
	/// that the store has at once.
	pub per_host: usize,
	/// The most peers that there are at once in one network. Of those
	/// that the node seeks there is one in a network, whatever is set.
	pub per_network: usize,
	/// How many strikes a host is banned at, and for how long, in
	/// milliseconds ([`Peers::strike`]).
	pub ban_strikes: u32,
	pub ban_for: u64,
	/// How long a peer is quiet before it is sent PING, and how long
	/// after one that is not answered the next is sent ([`PINGS`] of
	/// them, before it is dropped): in milliseconds.
	pub ping_after: u64,
	pub ping_again: u64,
}

impl Default for Limits {
	fn default() -> Self {
		Self {
			live: MAX_TABLE,
			outbound: usize::MAX,
			stored: usize::MAX,
			unconfirmed: MAX_HEARD,
			per_host: MAX_PER_HOST,
			per_network: MAX_PER_NETWORK,
			ban_strikes: BAN_STRIKES,
			ban_for: BAN_FOR,
			ping_after: PING_AFTER,
			ping_again: PING_AGAIN,
		}
	}
}

/// The peers of this node, shared by its threads.
pub struct Peers {
	/// What this node calls itself.
	id: Id,
	/// The key of the cookies: made anew each time the node starts.
	secret: [u8; blake3::KEY_LEN],
	/// How long it is since an address that was of a peer was seen when
	/// it is forgotten, in milliseconds; or 0, and none is.
	max_age: u64,
	limits: Limits,
	state: Mutex<State>,
	/// What the peers that another node is told of are chosen by.
	rng: Mutex<Rng>,
}

#[derive(Default)]
struct State {
	/// The peers: the nodes that answer.
	live: HashMap<SocketAddr, Live>,
	/// The addresses that may be of peers, and are tried.
	tried: HashMap<SocketAddr, Tried>,
	/// The peers from which the peers that they know are awaited, and how
	/// that came to be. PEERS is taken from no other, and from each of
	/// these once.
	asked: HashMap<SocketAddr, Asked>,
	/// The anchors, as the store has them.
	anchors: Vec<SocketAddr>,
	/// Of each host of a peer that sent what no honest peer sends, how
	/// many times, and when it last did ([`Peers::strike`]): by its
	/// address as it is banned ([`ban_key`]).
	strikes: HashMap<SocketAddr, (u32, u64)>,
	/// The hosts that are banned, and since when: by their address, of no
	/// port, but where it is the machine's own, where it is by its port.
	banned: HashMap<SocketAddr, u64>,
	/// The peers that a node that asks is told of in the while numbered
	/// as this says ([`TOLD_EVERY`]): one more than a message holds, so
	/// that a message holds as many but the one that asks.
	told: (u64, Vec<SocketAddr>),
	/// How many times each host was told of the peers in that while, by
	/// its address as it is banned ([`ban_key`]): so that one that asks
	/// again and again, at one address or many, is not had to be sent
	/// many times what it sends ([`Peers::telling`]).
	answered: (u64, HashMap<SocketAddr, u32>),
}

/// What a host is banned by: its address, of no port; or, of the machine
/// itself, where every node is at one address, the address and its port.
fn ban_key(addr: &SocketAddr) -> SocketAddr {
	match addr.ip().is_loopback() {
		true => *addr,
		false => SocketAddr::new(addr.ip(), 0),
	}
}

/// How long a strike counts: one that comes so long after the last
/// begins the count again.
pub const STRIKES_LAST: u64 = 10 * 60_000;
/// How many strikes a host is banned at, and for how long, unless it is
/// told otherwise.
pub const BAN_STRIKES: u32 = 5;
pub const BAN_FOR: u64 = 3_600_000;

impl State {
	/// Whether the host of `addr` is banned at `now`, for `ban_for`.
	fn is_banned(&self, addr: &SocketAddr, now: u64, ban_for: u64) -> bool {
		(self.banned.get(&ban_key(addr))).is_some_and(|since| now.saturating_sub(*since) < ban_for)
	}

	/// How many of the peers are ones that this node sought.
	fn outbound(&self) -> usize {
		self.live.values().filter(|live| live.outbound).count()
	}

	/// The networks that the peers that this node sought are in.
	fn sought_in(&self) -> HashSet<[u8; 2]> {
		let sought = self.live.iter().filter(|(_, live)| live.outbound);
		sought.filter_map(|(addr, _)| network(addr)).collect()
	}

	/// Has the peer at `addr` be a peer no more, at the time `now`. It
	/// may come back, and is tried as any address that was of a peer.
	fn part(&mut self, addr: &SocketAddr, now: u64) -> Option<Peer> {
		let live = self.live.remove(addr)?;
		self.asked.remove(addr);
		// One that the store has no room for is tried as one that was
		// only told of, and for no longer.
		let why = match (live.seed, live.stored) {
			(true, _) => Why::Seed,
			(false, true) => Why::Known,
			(false, false) => Why::Heard,
		};
		let wait = match live.joining {
			true => live.wait.max(RETRY_FIRST),
			false => RETRY_FIRST,
		};
		let tried = Tried {
			why,
			next: now + wait,
			wait,
			seen: live.stored.then_some(live.peer.last_seen),
			told: None,
			sought: live.peer.sought,
			anchor: false,
		};
		self.tried.insert(*addr, tried);
		Some(live.peer)
	}

	/// The peer that makes room for one that comes from `addr`, when
	/// there is room for no more that come: the last to come of those in
	/// the network that the most of them are in. None if those that came
	/// are no more crowded there than they would be, with this one, in
	/// the network it comes from: then it is the one that is not taken.
	fn crowded(&self, addr: &SocketAddr) -> Option<SocketAddr> {
		let came = || self.live.iter().filter(|(_, live)| !live.outbound);
		let mut crowd: HashMap<[u8; 2], usize> = HashMap::new();
		for (addr, _) in came() {
			*crowd.entry(group(addr)).or_default() += 1;
		}
		let own = crowd.get(&group(addr)).copied().unwrap_or(0);
		let (at, _) = came().max_by_key(|(at, live)| (crowd[&group(at)], live.since, **at))?;
		(crowd[&group(at)] > own + 1).then_some(*at)
	}

	/// The one that came that gives way to `addr`, which also comes, at
	/// `now`, where those that came fill the places of `of`: a network
	/// or a host, of which `party` says whose each is. No place is kept
	/// by coming first: the last to come of the party that has the most,
	/// if that is more than one more than the party of `addr` has; or,
	/// where none has more, and the party of `addr` has none, the one
	/// that has held its place longest, if that is long enough
	/// ([`HELD_AT_LEAST`]). None, and `addr` is not taken, else.
	fn giving_way<K: Eq + std::hash::Hash>(
		&self,
		addr: &SocketAddr,
		of: impl Fn(&SocketAddr) -> bool,
		party: impl Fn(&SocketAddr) -> K,
		now: u64,
	) -> Option<SocketAddr> {
		let came = || {
			let came = self
				.live
				.iter()
				.filter(|(_, live)| !live.outbound && !live.seed);
			came.filter(|(at, _)| of(at))
		};
		let mut parties: HashMap<K, usize> = HashMap::new();
		for (at, _) in came() {
			*parties.entry(party(at)).or_default() += 1;
		}
		let own = parties.get(&party(addr)).copied().unwrap_or(0);
		let most = came().max_by_key(|(at, live)| (parties[&party(at)], live.since, **at));
		if let Some((at, _)) = most.filter(|(at, _)| parties[&party(at)] > own + 1) {
			return Some(*at);
		}
		let (at, live) = came().min_by_key(|(at, live)| (live.since, **at))?;
		let held = now.saturating_sub(live.since) >= HELD_AT_LEAST;
		(own == 0 && held).then_some(*at)
	}
}

impl Limits {
	/// The most peers that there are at once of those that came to the
	/// node: what is left of the room for peers by those it seeks.
	fn inbound(&self) -> usize {
		match self.outbound {
			// With no number set for those it seeks, none are kept
			// for them.
			usize::MAX => self.live,
			outbound => self.live.saturating_sub(outbound),
		}
	}
}

/// How it came to be that the peers a peer knows are awaited from it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
	/// This node asked for them. When they come, it tells the peer of
	/// those that it knows itself.
	Asking,
	/// The peer asked this node for its own, and was told of them: it
	/// tells of its own in return, and is not answered again.
	Answering,
}

/// A peer, and what is kept of it to go on knowing it.
struct Live {
	peer: Peer,
	/// The last cookie that it gave this node, if it has given one: what
	/// a PING to it has as its echo.
	theirs: Option<Cookie>,
	/// How many PINGs it has been sent since it was last heard from.
	pings: u32,
	/// When it was last asked for the peers that it knows.
	asked: u64,
	/// When it was last put in the store.
	saved: u64,
	/// Whether it is in the store.
	stored: bool,
	/// Whether this node sought it: it answered a HELLO of this node,
	/// and did not come to it.
	outbound: bool,
	/// Whether it is one that the node was told of when it started.
	seed: bool,
	/// Since when it has been a peer.
	since: u64,
	/// Whether this node sought it, and it has not yet answered a PING:
	/// until it does, it may have refused this node ([`JOIN_WITHIN`]).
	joining: bool,
	/// Whether it has told this node of its peers since: as one does at
	/// once that refused it for want of room, and one that is busy does
	/// not.
	told: bool,
	/// How long it was waited for, the last time that it was tried: so
	/// that one that answered a HELLO and was no peer is tried again no
	/// sooner than it would have been.
	wait: u64,
}

/// An address that may be of a peer.
struct Tried {
	why: Why,
	/// When it is next to be tried.
	next: u64,
	/// How long it was from the last time it was tried to then: nothing,
	/// if it has not been tried.
	wait: u64,
	/// When it was last seen as a peer, if it is in the store as one.
	seen: Option<u64>,
	/// The address, whatever the port, of the peer that told of it, if
	/// it is tried on the word of a peer alone.
	told: Option<IpAddr>,
	/// Whether this node has itself found a node there before, by
	/// seeking it. Such are tried before the rest.
	sought: bool,
	/// Whether it was an anchor when the node last ran.
	anchor: bool,
}

/// How many turns there are in which addresses are tried.
const TURNS: u8 = 3;

impl Tried {
	/// The turn in which it is tried, of those that are due. First
	/// those that the node was told of when it started and its anchors;
	/// then those that it has itself found a node at before; and then
	/// the rest.
	fn turn(&self) -> u8 {
		match self.why {
			Why::Seed => 0,
			_ if self.anchor => 0,
			Why::Known if self.sought => 1,
			_ => 2,
		}
	}
}

/// Why an address is tried.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
	/// The node was told of it when it started. It is tried for ever.
	Seed,
	/// It was a peer, in this run of the node or one before. It is tried
	/// for ever.
	Known,
	/// A peer told of it. It is tried for a while, and then no more.
	Heard,
}

impl Peers {
	pub fn new(id: Id, secret: [u8; blake3::KEY_LEN]) -> Self {
		// Of the secret, and so known to no other node.
		let seed = blake3::keyed_hash(&secret, b"peers to tell of");
		Self {
			id,
			secret,
			max_age: 0,
			limits: Limits::default(),
			state: Mutex::default(),
			rng: Mutex::new(Rng::from_seed(&seed)),
		}
	}

	/// The same, but with `limits` on how many peers there are.
	pub fn with_limits(mut self, limits: Limits) -> Self {
		self.limits = limits;
		self
	}

	/// The same, but with an address that was of a peer forgotten when
	/// it has not been seen for `max_age` milliseconds, or with 0, never.
	pub fn forget_after(mut self, max_age: u64) -> Self {
		self.max_age = max_age;
		self
	}

	/// What this node calls itself.
	pub fn id(&self) -> &Id {
		&self.id
	}

	/// Notes `addrs` as addresses that the node is told to make itself
	/// known to. They are tried from the next tick on.
	pub fn seed(&self, addrs: &[SocketAddr]) {
		for addr in addrs {
			self.try_for(*addr, Why::Seed, None, false);
		}
	}

	/// Notes `peers` as the peers that the store has from the last time
	/// the node ran: the address of each, when it was last seen, and
	/// whether this node has itself found it there by seeking it. They
	/// are tried from the next tick on.
	pub fn know(&self, peers: &[(SocketAddr, u64, bool)]) {
		for (addr, seen, sought) in peers {
			self.try_for(*addr, Why::Known, Some(*seen), *sought);
		}
	}

	fn try_for(&self, addr: SocketAddr, why: Why, seen: Option<u64>, sought: bool) {
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		if state.live.contains_key(&addr) || !is_v4(&addr) {
			return;
		}
		// (Not one of a host that is banned, unless the node was told of
		// it: its time is not known here, and it is not tried while it is
		// banned.)
		if why != Why::Seed && state.banned.contains_key(&ban_key(&addr)) {
			return;
		}
		let tried = state.tried.entry(addr).or_insert(Tried {
			why,
			next: 0,
			wait: 0,
			seen,
			told: None,
			sought,
			anchor: false,
		});
		// What the node is told of it is told of for good.
		if why == Why::Seed {
			tried.why = why;
		}
		if seen.is_some() {
			tried.seen = seen;
		}
		tried.sought |= sought;
	}

	/// Notes `addrs` as the anchors that the store has from the last
	/// time the node ran. They are tried from the next tick on, before
	/// any but those the node is told of; and if one is not known of
	/// otherwise, only for a while.
	pub fn anchor(&self, addrs: &[SocketAddr]) {
		let mut state = self.state.lock().unwrap();
		for addr in addrs.iter().filter(|addr| is_v4(addr)) {
			let tried = state.tried.entry(*addr).or_insert(Tried {
				why: Why::Heard,
				next: 0,
				wait: 0,
				seen: None,
				told: None,
				sought: true,
				anchor: true,
			});
			tried.anchor = true;
		}
		state.anchors = addrs.to_vec();
	}

	/// The peers, in no order.
	pub fn peers(&self) -> Vec<(SocketAddr, Peer)> {
		let state = self.state.lock().unwrap();
		state
			.live
			.iter()
			.map(|(addr, live)| (*addr, live.peer.clone()))
			.collect()
	}

	/// How many peers there are: the nodes that answer.
	pub fn len(&self) -> usize {
		self.state.lock().unwrap().live.len()
	}

	pub fn is_empty(&self) -> bool {
		self.len() == 0
	}

	/// How many peers are known of: those that answer, and those that
	/// the node was told of or once had as peers and that do not. What a
	/// peer has told of and has never answered is not among them.
	pub fn known_len(&self) -> usize {
		let state = self.state.lock().unwrap();
		let tried = state.tried.values();
		state.live.len() + tried.filter(|tried| tried.why != Why::Heard).count()
	}

	/// The cookie of the kind `kind` for `addr` in the window of time
	/// numbered `window`.
	fn cookie_of(&self, kind: u8, addr: &SocketAddr, window: u64) -> Cookie {
		let mut input = [0; ADDR_LEN + 9];
		input[..ADDR_LEN].copy_from_slice(&encode_addr(addr));
		input[ADDR_LEN..ADDR_LEN + 8].copy_from_slice(&window.to_be_bytes());
		input[ADDR_LEN + 8] = kind;
		let hash = blake3::keyed_hash(&self.secret, &input);
		hash[..16].try_into().unwrap()
	}

	/// The cookie for `addr` in the window of time numbered `window`,
	/// that goes with any message but HELLO.
	fn cookie(&self, addr: &SocketAddr, window: u64) -> Cookie {
		self.cookie_of(GIVEN, addr, window)
	}

	/// Whether `cookie` is one of the kind `kind` that was sent to
	/// `addr`, not long before `now`.
	fn kind_ok(&self, kind: u8, addr: &SocketAddr, cookie: &Cookie, now: u64) -> bool {
		let window = now / COOKIE_WINDOW;
		*cookie == self.cookie_of(kind, addr, window)
			|| window > 0 && *cookie == self.cookie_of(kind, addr, window - 1)
	}

	/// Whether `cookie` is one that was sent to `addr`, not long before
	/// `now`, with any message but HELLO.
	fn cookie_ok(&self, addr: &SocketAddr, cookie: &Cookie, now: u64) -> bool {
		self.kind_ok(GIVEN, addr, cookie, now)
	}

	/// The message that begins making this node known to the one at `to`.
	pub fn hello(&self, to: &SocketAddr, now: u64) -> Message {
		self.hello_of(SOUGHT, to, now)
	}

	/// The HELLO to the one at `to`, with a cookie of the kind `kind`:
	/// [`SOUGHT`] for one that the node seeks, [`KEPT`] for a peer that
	/// it has.
	fn hello_of(&self, kind: u8, to: &SocketAddr, now: u64) -> Message {
		Message::Hello {
			id: self.id,
			cookie: self.cookie_of(kind, to, now / COOKIE_WINDOW),
		}
	}

	/// The message that asks the peer at `to` whether it is still there.
	/// `theirs` is the last cookie that the peer gave this node.
	fn ping(&self, to: &SocketAddr, theirs: Option<Cookie>, now: u64) -> Message {
		Message::Ping {
			cookie: self.cookie(to, now / COOKIE_WINDOW),
			// With none, the peer answers still, and gives one.
			echo: theirs.unwrap_or_default(),
		}
	}

	/// Takes `message`, which came from `from` at the time `now`, in
	/// milliseconds since the start of 1970.
	pub fn handle(&self, from: SocketAddr, message: Message, now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		if !is_v4(&from) {
			return outcome;
		}
		// From a host that is banned nothing is taken but HELLO, which is
		// answered as it is from any address: so it is not told of the
		// peers with the cookie that it is given, nor made anything.
		let hello = matches!(message, Message::Hello { .. });
		let ban_for = self.limits.ban_for;
		if !hello && (self.state.lock().unwrap()).is_banned(&from, now, ban_for) {
			return outcome;
		}
		match message {
			// From any address, true or not: the answer is no longer than
			// the message, and nothing is kept.
			Message::Hello { id, cookie } => {
				// One with the id of this node is this node itself, by an
				// address it was given as another's: or is made to seem
				// so by one that knows the id, which all may. It is not
				// answered, and nothing is done about it.
				if id != self.id {
					let ack = Message::HelloAck {
						id: self.id,
						echo: cookie,
						cookie: self.cookie(&from, now / COOKIE_WINDOW),
					};
					outcome.send.push((from, ack));
				}
			}
			// The node at `from` has the HELLO that was sent there, with
			// the cookie that only a HELLO has: it is a peer, and one
			// that this node sought, and is asked for the peers it knows.
			// Or, where it was a peer that the HELLO was sent to, it is
			// one still, if it is one now, and is asked: and if it is
			// none now, it is made none by it.
			Message::HelloAck { id, echo, cookie } => {
				let sought = self.kind_ok(SOUGHT, &from, &echo, now);
				if id != self.id && (sought || self.kind_ok(KEPT, &from, &echo, now)) {
					// (With no id, one that is no peer is made none.)
					let id = sought.then_some(id);
					let asked = Some(Asked::Asking);
					// (One that is a peer already is shown to be there by
					// this, and not to have this node for a peer, as only
					// its answer to a PING shows: the pings that it has
					// left unanswered are unanswered still.)
					let quiet = |state: &State| {
						let live = state.live.get(&from)?;
						Some((live.peer.last_seen, live.pings))
					};
					let was = quiet(&self.state.lock().unwrap());
					self.confirm(&mut outcome, from, id, Some(cookie), now, asked);
					if let Some((seen, pings)) = was.filter(|(_, pings)| *pings > 0) {
						let mut state = self.state.lock().unwrap();
						if let Some(live) = state.live.get_mut(&from) {
							(live.peer.last_seen, live.pings) = (seen, pings);
						}
					}
					if let Some(confirmed) = &outcome.confirmed {
						let get = Message::GetPeers {
							id: self.id,
							echo: cookie,
							cookie: self.cookie(&from, now / COOKIE_WINDOW),
						};
						outcome.send.push((from, get));
						// And one that is new is asked whether it has this
						// node for a peer: it answers a PING only if it does,
						// and is a peer no more if it does not
						// ([`JOIN_WITHIN`]).
						if confirmed.new {
							outcome
								.send
								.push((from, self.ping(&from, Some(cookie), now)));
						}
					}
				}
			}
			// And so has this one: it is a peer, and is answered, and its
			// own peers are awaited in return.
			Message::GetPeers { id, echo, cookie } => {
				if id != self.id && self.cookie_ok(&from, &echo, now) {
					let asked = Some(Asked::Answering);
					self.confirm(&mut outcome, from, Some(id), Some(cookie), now, asked);
					// With the cookie that came with the asking, by which
					// the one that asked knows whom the answer is from. (Of
					// none, where its host was told of them as often as it
					// may be in a while: which is less than it sent.)
					let peers = match self.telling(&from, now) {
						true => self.sample(&from, now),
						false => Vec::new(),
					};
					let echo = cookie;
					outcome.send.push((from, Message::Peers { echo, peers }));
				}
			}
			// Taken only from a peer that they are awaited from, and only
			// with a cookie that this node gave the peer: so only from
			// the peer, and not from another that gives its address as
			// the one it sends from. Each address that is not known is
			// tried, and is of a peer if it answers. A peer that this
			// node asked is told in return of the peers that this node
			// knows.
			Message::Peers { echo, peers } if self.cookie_ok(&from, &echo, now) => {
				let mut guard = self.state.lock().unwrap();
				let state = &mut *guard;
				if let Some(live) = state.live.get_mut(&from) {
					live.told = true;
				}
				let asked = state.asked.remove(&from);
				if asked.is_some() {
					let mut wanted = self.limits.outbound.saturating_sub(state.outbound());
					// No more are tried at once on the word of peers than
					// is set: nor on the word of one host than a message
					// holds, so that it takes many to fill the room there
					// is; nor at one host than may be peers there, so that
					// a host that is no node is not sent much.
					let teller = from.ip();
					let (mut heard, mut told) = (0, 0);
					let mut hosts: HashMap<IpAddr, usize> = HashMap::new();
					// (And which each host told of, that are heard of and no
					// more: one of the host's that told of the most makes
					// room, when there is none.)
					let mut tellers: HashMap<IpAddr, Vec<SocketAddr>> = HashMap::new();
					// (And of each host, which each told of there: so that
					// what one told of a host does not keep what another
					// tells of it from being tried.)
					let mut at_hosts: HashMap<IpAddr, Vec<(Option<IpAddr>, SocketAddr)>> =
						HashMap::new();
					for (addr, tried) in state.tried.iter() {
						if tried.why == Why::Heard {
							heard += 1;
							told += usize::from(tried.told == Some(teller));
							*hosts.entry(addr.ip()).or_default() += 1;
							at_hosts
								.entry(addr.ip())
								.or_default()
								.push((tried.told, *addr));
							if let Some(by) = tried.told.filter(|by| *by != teller) {
								tellers.entry(by).or_default().push(*addr);
							}
						}
					}
					// Nor is one tried now in a network that the node has
					// sought a peer in: it waits, as all do when the node
					// seeks none.
					let taken = state.sought_in();
					for addr in peers.into_iter().take(MAX_PEERS) {
						let known =
							state.live.contains_key(&addr) || state.tried.contains_key(&addr);
						// (Nor one of a host that is banned, at any port.)
						let banned = state.is_banned(&addr, now, ban_for);
						if addr == from || known || banned || !heard_usable(&addr, &from) {
							continue;
						}
						if told >= MAX_PEERS {
							break;
						}
						// With room for no more, one that another host told
						// of makes room, if that host told of more than this
						// one has: so that the first hosts to tell of many do
						// not keep what the others tell of from being heard,
						// and each comes to a like share.
						if heard >= self.limits.unconfirmed {
							let most = tellers.values_mut().max_by_key(|of| of.len());
							let Some(gone) =
								most.filter(|of| of.len() > told + 1).and_then(Vec::pop)
							else {
								break;
							};
							state.tried.remove(&gone);
							if let Some(at_host) = hosts.get_mut(&gone.ip()) {
								*at_host = at_host.saturating_sub(1);
							}
							heard -= 1;
						}
						// With as many tried at its host as may be, one that
						// another host told of there gives way to it, if that
						// host told of more there than this one did, by more
						// than one.
						let at_host = hosts.entry(addr.ip()).or_default();
						if *at_host >= self.limits.per_host {
							let there = at_hosts.entry(addr.ip()).or_default();
							let told_by = |of: Option<IpAddr>| {
								there.iter().filter(|(by, _)| *by == of).count()
							};
							let own = told_by(Some(teller));
							let most = (there.iter().map(|(by, _)| (told_by(*by), *by)).max())
								.filter(|(count, by)| *by != Some(teller) && *count > own + 1);
							let Some((_, most)) = most else {
								continue;
							};
							let at = (there.iter())
								.rposition(|(by, _)| *by == most)
								.expect("one of it");
							let (_, gone) = there.remove(at);
							state.tried.remove(&gone);
							if let Some(of) = tellers.get_mut(&most.unwrap_or(teller)) {
								of.retain(|at| *at != gone);
							}
							heard -= 1;
							*at_host -= 1;
						}
						*at_host += 1;
						at_hosts
							.entry(addr.ip())
							.or_default()
							.push((Some(teller), addr));
						// It is tried at once if the node seeks peers, and
						// if not, waits until it does.
						let mut tried = Tried {
							why: Why::Heard,
							next: now,
							wait: 0,
							seen: None,
							told: Some(teller),
							sought: false,
							anchor: false,
						};
						let free = network(&addr).is_none_or(|net| !taken.contains(&net));
						if wanted > 0 && free {
							wanted -= 1;
							outcome.send.push((addr, self.hello(&addr, now)));
							tried.next = now + RETRY_FIRST;
							tried.wait = RETRY_FIRST;
						}
						state.tried.insert(addr, tried);
						heard += 1;
						told += 1;
					}
				}
				if asked == Some(Asked::Asking) {
					// With the last cookie that the peer gave this node,
					// which is that of its HELLO_ACK if there is no later.
					// (Not where its host was told of them as often as it
					// may be in a while.)
					let theirs = state.live.get(&from).and_then(|live| live.theirs);
					let echo = theirs.unwrap_or_default();
					drop(guard);
					if self.telling(&from, now) {
						let peers = self.sample(&from, now);
						outcome.send.push((from, Message::Peers { echo, peers }));
					}
				}
			}
			// With no such cookie, it is not known whom it is from.
			Message::Peers { .. } => {}
			// Answered if it is from a peer, and from no other: so that
			// a node that has this one for a peer, and is none of this
			// one's, as when this one has started again or had no room
			// for it, is told so by having no answer, and makes itself
			// known again ([`Peers::tick`]). With the cookie that the
			// peer at `from` was given, it shows that the peer is there,
			// as its answer to a PING would.
			Message::Ping { cookie, echo } => {
				if self.cookie_ok(&from, &echo, now) {
					self.confirm(&mut outcome, from, None, Some(cookie), now, None);
				}
				if self.state.lock().unwrap().live.contains_key(&from) {
					let pong = Message::Pong {
						echo: cookie,
						cookie: self.cookie(&from, now / COOKIE_WINDOW),
					};
					outcome.send.push((from, pong));
				}
			}
			// The peer at `from` is still there.
			Message::Pong { echo, cookie } => {
				if self.cookie_ok(&from, &echo, now) {
					self.confirm(&mut outcome, from, None, Some(cookie), now, None);
				}
			}
			// The messages of the chain are not for the peers to take
			// ([`crate::sync`]).
			Message::Tip { .. }
			| Message::GetHeaders { .. }
			| Message::Headers { .. }
			| Message::GetParts { .. }
			| Message::GetObject { .. }
			| Message::GetState { .. }
			| Message::Part { .. }
			| Message::Have { .. }
			| Message::GetLeaves { .. }
			| Message::Leaves { .. }
			| Message::Session { .. }
			| Message::SessionState { .. }
			| Message::GetAnnounce { .. }
			| Message::Announce { .. }
			| Message::Offer { .. }
			| Message::Notice { .. }
			| Message::Step { .. }
			| Message::Carry { .. } => {}
		}
		outcome
	}

	/// The peer at `addr` sent what no honest peer sends, at `now`: a
	/// wrong answer to what it was asked for, or a block or header that
	/// is no block's. A strike, of which the last that came within a
	/// while ([`STRIKES_LAST`]) are counted: at so many, the host is
	/// banned for a time ([`Limits`]). It is then a peer no more, at any
	/// port, and is not made one again, nor tried, while it is banned.
	/// One that the node was told of when it started is never struck. The
	/// host, if it is banned now.
	pub fn strike(&self, addr: &SocketAddr, now: u64) -> Option<IpAddr> {
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		let seed = |addr: &SocketAddr| {
			state.live.get(addr).is_some_and(|live| live.seed)
				|| state
					.tried
					.get(addr)
					.is_some_and(|tried| tried.why == Why::Seed)
		};
		if seed(addr) || !state.live.contains_key(addr) {
			return None;
		}
		// (Counted for the host, as it is banned: not for each port of it,
		// so that one that comes from several has no more strikes.)
		let key = ban_key(addr);
		let struck = state.strikes.entry(key).or_insert((0, now));
		if now.saturating_sub(struck.1) >= STRIKES_LAST {
			struck.0 = 0;
		}
		*struck = (struck.0 + 1, now);
		if struck.0 < self.limits.ban_strikes {
			return None;
		}
		// Banned: room is made, the oldest ban let go, for no more than
		// so many at once.
		state.strikes.remove(&key);
		let most = 4 * self.limits.live.max(1);
		while state.banned.len() >= most {
			let oldest = state.banned.iter().min_by_key(|(_, since)| **since);
			let Some(oldest) = oldest.map(|(key, _)| *key) else {
				break;
			};
			state.banned.remove(&oldest);
		}
		state.banned.insert(key, now);
		let of_host = |at: &SocketAddr| ban_key(at) == key && !seed(at);
		let gone: Vec<SocketAddr> = state
			.live
			.keys()
			.filter(|at| of_host(at))
			.copied()
			.collect();
		let tried: Vec<SocketAddr> = state
			.tried
			.keys()
			.filter(|at| of_host(at))
			.copied()
			.collect();
		for at in &gone {
			state.live.remove(at);
			state.asked.remove(at);
		}
		for at in tried {
			state.tried.remove(&at);
		}
		Some(addr.ip())
	}

	/// How many hosts are banned at `now`.
	pub fn banned(&self, now: u64) -> usize {
		let state = self.state.lock().unwrap();
		let ban_for = self.limits.ban_for;
		(state.banned.values())
			.filter(|since| now.saturating_sub(**since) < ban_for)
			.count()
	}

	/// Whether a message of the peers' own that came from `from` at the
	/// time `now` is one that the node has reason to hear: it has a
	/// cookie that this node sent to that address not long before, or
	/// it is a HELLO, which has none, from an address that this node
	/// knows, as a peer or as one that it tries; or a PING from a peer.
	/// It is what the request log goes by, and nothing else does: what
	/// is done about a message is [`Peers::handle`]'s to say.
	pub fn expects(&self, from: &SocketAddr, message: &Message, now: u64) -> bool {
		let known = |tried: bool| {
			let state = self.state.lock().unwrap();
			state.live.contains_key(from) || tried && state.tried.contains_key(from)
		};
		match message {
			Message::Hello { .. } => known(true),
			Message::HelloAck { echo, .. } => {
				self.kind_ok(SOUGHT, from, echo, now) || self.kind_ok(KEPT, from, echo, now)
			}
			Message::GetPeers { echo, .. }
			| Message::Peers { echo, .. }
			| Message::Pong { echo, .. } => self.cookie_ok(from, echo, now),
			Message::Ping { echo, .. } => self.cookie_ok(from, echo, now) || known(false),
			_ => false,
		}
	}

	/// Whether a message of the chain that came from `from` at the time
	/// `now`, with the echo `echo`, is to be heard: it is from a peer,
	/// and the echo is a cookie that this node sent to that address not
	/// long before.
	pub fn hears(&self, from: &SocketAddr, echo: &Cookie, now: u64) -> bool {
		if !self.cookie_ok(from, echo, now) {
			return false;
		}
		// (And one that this node sought, and that has not yet answered a
		// PING, has it for a peer: it sends what it sends only to its
		// peers. [`JOIN_WITHIN`].)
		let mut state = self.state.lock().unwrap();
		let Some(live) = state.live.get_mut(from) else {
			return false;
		};
		live.joining = false;
		true
	}

	/// The peers that a message of the chain can be sent to, each with
	/// the last cookie that it gave this node: which is the echo of
	/// such a message. In the order of their addresses.
	pub fn reachable(&self) -> Vec<(SocketAddr, Cookie)> {
		let state = self.state.lock().unwrap();
		let live = state.live.iter();
		let mut all: Vec<_> = live
			.filter_map(|(addr, live)| Some((*addr, live.theirs?)))
			.collect();
		all.sort();
		all
	}

	/// Notes on `outcome` that the node at `addr` has shown itself to be
	/// there. If it is a peer, it is one that has just been heard from.
	/// If it is not, and has said that it calls itself `id`, it is made
	/// one, unless there is room for no more. `theirs` is the cookie that
	/// it gave this node as it did so, if it gave one. With `asked`, the
	/// peers that it knows are awaited from it.
	fn confirm(
		&self,
		outcome: &mut Outcome,
		addr: SocketAddr,
		id: Option<Id>,
		theirs: Option<Cookie>,
		now: u64,
		asked: Option<Asked>,
	) {
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		let new = !state.live.contains_key(&addr);
		if new {
			let Some(id) = id else {
				return;
			};
			// Not one of a host that is banned.
			if state.is_banned(&addr, now, self.limits.ban_for) {
				return;
			}
			// One that this node sought is among those it seeks, of which
			// there are only so many, unless it is one the node was told
			// of. One that came to it is among the rest. Each is counted
			// apart from the other, at every level: so those that came do
			// not keep the node from those it seeks.
			let outbound = asked == Some(Asked::Asking);
			let seed = state
				.tried
				.get(&addr)
				.is_some_and(|tried| tried.why == Why::Seed);
			let alike = |live: &Live| live.outbound == outbound;
			// Nor are there more than a few at the one address: of those
			// that came, where there are as many, one there gives way to
			// it, as its ports cannot be told apart, if it has held its
			// place long enough ([`State::giving_way`]).
			let host = addr.ip();
			let at_host = |at: &SocketAddr| at.ip() == host;
			let here = state
				.live
				.iter()
				.filter(|(at, live)| at_host(at) && alike(live));
			let mut parting = None;
			if here.count() >= self.limits.per_host {
				parting = (!outbound)
					.then(|| state.giving_way(&addr, at_host, |at| *at, now))
					.flatten();
				if parting.is_none() {
					return;
				}
			}
			// Nor more than a few in the one network, and of those that
			// the node sought, one: but for those it was told of. Of those
			// that came, where there are as many, one gives way to it, of
			// the host that has the most there, or by time where none has
			// more than its host would ([`State::giving_way`]).
			if let (Some(net), false, None) = (network(&addr), seed, parting) {
				let in_net = |at: &SocketAddr| network(at) == Some(net);
				let there = state
					.live
					.iter()
					.filter(|(at, live)| in_net(at) && alike(live));
				let count = there.count();
				if outbound && count > 0 {
					return;
				}
				if !outbound && count >= self.limits.per_network {
					parting = state.giving_way(&addr, in_net, |at| at.ip(), now);
					if parting.is_none() {
						return;
					}
				}
			}
			// And with room for no more that came, one of them makes room
			// for it, if they are crowded in one network and it is not of it.
			let room = match outbound {
				true if seed => usize::MAX,
				true => self.limits.outbound,
				false => self.limits.inbound(),
			};
			let count = state.live.values().filter(|live| alike(live)).count();
			if parting.is_none() && count >= room {
				parting = (!outbound).then(|| state.crowded(&addr)).flatten();
				if parting.is_none() {
					return;
				}
			}
			if parting.is_none() && state.live.len() >= self.limits.live {
				return;
			}
			if let Some(parting) = parting {
				let peer = state.part(&parting, now);
				outcome.dropped = peer.map(|peer| (parting, peer));
			}
			// It is in the store already if it was a peer before.
			let tried = state.tried.remove(&addr);
			// It is one that this node has found by seeking if it is now,
			// or was before.
			let sought = outbound || tried.as_ref().is_some_and(|tried| tried.sought);
			let wait = tried.as_ref().map_or(0, |tried| tried.wait);
			let live = Live {
				peer: Peer {
					id,
					last_seen: now,
					sought,
				},
				theirs: None,
				pings: 0,
				// It has not been asked for its peers, and is at the
				// next tick if it is not now; nor has it been saved.
				asked: 0,
				saved: 0,
				stored: tried.is_some_and(|tried| tried.seen.is_some()),
				outbound,
				seed,
				since: now,
				joining: outbound,
				told: false,
				wait,
			};
			state.live.insert(addr, live);
		}
		// It is put in the store when it is new, and now and then after.
		// One that is not there yet needs room: if there is none, the
		// address that it is longest since it was seen, of those that do
		// not answer, is forgotten for it; and if all that are there do
		// answer, it is not put there. Nor are there more of one host
		// there than may be peers at one: so that a host that comes from
		// one port after another, as any can, has the places of its own
		// ports and not those of every other host. One of its own that
		// does not answer makes room for another.
		let Some((stored, saved)) = state.live.get(&addr).map(|live| (live.stored, live.saved))
		else {
			return;
		};
		let mut save = new || now.saturating_sub(saved) >= SAVE_EVERY;
		if save && !stored {
			let host = addr.ip();
			let here = |at: &SocketAddr| at.ip() == host;
			let live = state.live.iter().filter(|(_, live)| live.stored);
			let (live, live_here) = (
				live.clone().count(),
				live.filter(|(at, _)| here(at)).count(),
			);
			let quiet = state
				.tried
				.iter()
				.filter_map(|(addr, tried)| Some((tried.seen?, *addr)));
			let quiet_here = quiet.clone().filter(|(_, at)| here(at));
			let full = live + quiet.clone().count() >= self.limits.stored;
			let full_here = live_here + quiet_here.clone().count() >= self.limits.per_host;
			let oldest = match (full_here, full) {
				(true, _) => Some(quiet_here.min()),
				(false, true) => Some(quiet.min()),
				(false, false) => None,
			};
			match oldest {
				Some(Some((_, oldest))) => {
					if state
						.tried
						.get(&oldest)
						.is_some_and(|tried| tried.why == Why::Known)
					{
						state.tried.remove(&oldest);
					} else if let Some(tried) = state.tried.get_mut(&oldest) {
						tried.seen = None;
					}
					outcome.forget = Some(oldest);
				}
				Some(None) => save = false,
				None => {}
			}
		}
		let Some(live) = state.live.get_mut(&addr) else {
			return;
		};
		live.peer.last_seen = now;
		live.pings = 0;
		// It has this node for a peer, if what came is a PING, a PONG or
		// GET_PEERS of it: and not if only a HELLO_ACK, which any sends.
		if asked != Some(Asked::Asking) {
			live.joining = false;
		}
		if theirs.is_some() {
			live.theirs = theirs;
		}
		if let Some(id) = id {
			live.peer.id = id;
		}
		if let Some(asked) = asked {
			live.asked = now;
			state.asked.insert(addr, asked);
		}
		let asking = asked == Some(Asked::Answering);
		outcome.save = save;
		if save {
			live.saved = now;
			live.stored = true;
		}
		outcome.confirmed = Some(Confirmed {
			addr,
			peer: live.peer.clone(),
			new,
			asking,
		});
	}

	/// Looks over the peers and the addresses that are tried, at the
	/// time `now`, and says what is to be sent. It is to be called every
	/// second or so.
	pub fn tick(&self, now: u64) -> Tick {
		let mut tick = Tick::default();
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		// Bans that are over, and strikes that count no more, are let go.
		let ban_for = self.limits.ban_for;
		state
			.banned
			.retain(|_, since| now.saturating_sub(*since) < ban_for);
		state
			.strikes
			.retain(|_, struck| now.saturating_sub(struck.1) < STRIKES_LAST);
		// The addresses that are due are tried, each less often than the
		// time before. When one has been tried as seldom as anything is,
		// it is given up if a peer told of it; and if it was a peer and
		// has not been seen for too long, it is forgotten, and given up
		// too unless the node was told of it. So an address is not given
		// up, however long the node has not run, before it has been
		// tried a number of times.
		//
		// And an address is tried only while the node seeks peers: when
		// it has as many as it seeks, the rest wait as they are, but for
		// those it was told of when it started. No more are tried at
		// once than it has yet to find: and first those that the node
		// has itself found a node at before, its anchors before any, so
		// that the rest are tried only when there are not enough of those. Nor is one tried in a
		// network that the node has sought a peer in, or has just tried
		// another in: it goes untried this time, as if it had not
		// answered.
		//
		// But while the node has no peer at all, no address that was of a
		// peer is forgotten or given up, nor an anchor: it is then the
		// node that is cut off, and not to be told by that which of them
		// are of nodes no more. Each is tried, as seldom as anything is,
		// for as long as it runs. (What a peer only told of is given up as
		// ever.)
		let mut wanted = self.limits.outbound.saturating_sub(state.outbound());
		let mut taken = state.sought_in();
		let mut given_up = Vec::new();
		let alone = state.live.is_empty();
		for turn in 0..TURNS {
			for (addr, tried) in state.tried.iter_mut() {
				if tried.next > now || tried.turn() != turn {
					continue;
				}
				if tried.wait >= RETRY_MOST {
					let old =
						|seen: u64| self.max_age > 0 && now.saturating_sub(seen) >= self.max_age;
					if tried.seen.is_some_and(old) && !alone {
						tick.forgotten.push(*addr);
						tried.seen = None;
						if tried.why == Why::Known {
							tried.why = Why::Heard;
						}
					}
					if tried.why == Why::Heard && !(alone && tried.anchor) {
						given_up.push(*addr);
						continue;
					}
				}
				let mut free = true;
				// (One of a host that is banned goes untried, as if it had
				// not answered, unless the node was told of it: the bans
				// that are over were let go of above.)
				let seed = tried.why == Why::Seed;
				if !seed && state.banned.contains_key(&ban_key(addr)) {
					free = false;
				} else if !seed {
					if wanted == 0 {
						continue;
					}
					free = network(addr).is_none_or(|net| taken.insert(net));
					wanted -= usize::from(free);
				}
				if free {
					tick.send.push((*addr, self.hello(addr, now)));
				}
				tried.wait = match tried.wait {
					0 => RETRY_FIRST,
					wait => (2 * wait).min(RETRY_MOST),
				};
				tried.next = now + tried.wait;
			}
		}
		for addr in given_up {
			state.tried.remove(&addr);
		}
		// The peers that have been quiet are sent PING, and those that
		// have left too many unanswered are peers no more.
		let mut quiet = Vec::new();
		for (addr, live) in state.live.iter_mut() {
			// One that was sought, and did not answer as a peer, is none:
			// until then it is asked again each time. (The first PING may be
			// taken by the peer before the GET_PEERS that came with it, by
			// another of its threads, and before it has this node for a
			// peer; or either may be lost.)
			// (But only one that has answered at all, by telling of its
			// peers, as one that refused it does at once: one that is busy,
			// and answers nothing, is waited for as any peer is.)
			if live.joining {
				let over = now.saturating_sub(live.since) >= JOIN_WITHIN;
				if over && live.told {
					quiet.push(*addr);
					continue;
				}
				if !over {
					tick.send.push((*addr, self.ping(addr, live.theirs, now)));
					continue;
				}
			}
			let silence = now.saturating_sub(live.peer.last_seen);
			let (after, again) = (self.limits.ping_after, self.limits.ping_again);
			if silence >= after + again * live.pings as u64 {
				if live.pings >= PINGS {
					quiet.push(*addr);
					continue;
				}
				tick.send.push((*addr, self.ping(addr, live.theirs, now)));
				// One that left a PING unanswered may be there, and have
				// this node for a peer no longer: it is begun with again,
				// which makes this node its peer if it has room.
				if live.pings > 0 {
					tick.send.push((*addr, self.hello_of(KEPT, addr, now)));
					live.asked = now;
				}
				live.pings += 1;
			}
			// To ask a peer for its peers is to begin again with it: it
			// answers only one that has its cookie of the moment.
			if now.saturating_sub(live.asked) >= ASK_EVERY {
				tick.send.push((*addr, self.hello_of(KEPT, addr, now)));
				live.asked = now;
			}
		}
		for addr in quiet {
			if let Some(peer) = state.part(&addr, now) {
				tick.dropped.push((addr, peer));
			}
		}
		// The anchors are the peers that the node sought, and was not
		// told of, that it has had longest. When there are none, those
		// that the store has are left there.
		let lasting = state.live.iter();
		let lasting = lasting.filter(|(_, live)| live.outbound && !live.seed);
		let mut lasting: Vec<(u64, SocketAddr)> =
			lasting.map(|(addr, live)| (live.since, *addr)).collect();
		lasting.sort();
		lasting.truncate(ANCHORS);
		let anchors: Vec<SocketAddr> = lasting.into_iter().map(|(_, addr)| addr).collect();
		if !anchors.is_empty() && anchors != state.anchors {
			state.anchors.clone_from(&anchors);
			tick.anchors = Some(anchors);
		}
		tick
	}

	/// Peers to tell the node at `to` of, at the time `now`: all but
	/// itself, or if there are more than a message holds, as many of them
	/// as it does. Those are the same in a while ([`TOLD_EVERY`]), for
	/// every node that asks, but for any that are peers no more, whose
	/// places others take: so that one that asks again and again, at one
	/// address or many, is told of no more in a while than a message
	/// holds, and of a few more for those that go. In the next while they
	/// are others. None is told of that is nearer to this node than the
	/// one that asks ([`heard_usable`]): the peers of this machine and of
	/// the networks about it are not told of to a peer of elsewhere.
	fn sample(&self, to: &SocketAddr, now: u64) -> Vec<SocketAddr> {
		let mut guard = self.state.lock().unwrap();
		let State { live, told, .. } = &mut *guard;
		let (window, told) = told;
		if *window != now / TOLD_EVERY {
			*window = now / TOLD_EVERY;
			told.clear();
		}
		told.retain(|addr| live.contains_key(addr));
		// (One more than a message holds, so that one of them may be the
		// one that asks.)
		let most = MAX_PEERS + 1;
		if told.len() < most && live.len() > told.len() {
			let had: HashSet<SocketAddr> = told.iter().copied().collect();
			let others = live.keys().filter(|addr| !had.contains(addr));
			let others: Vec<SocketAddr> = others.copied().collect();
			told.extend(self.some_of(others, most - told.len()));
		}
		// (Nor is one told of that it would not try: one nearer to this
		// node than it is, as of this machine to a peer of another.)
		let others = told
			.iter()
			.filter(|addr| *addr != to && heard_usable(addr, to));
		others.take(MAX_PEERS).copied().collect()
	}

	/// Whether the host of `to` may be told of the peers at `now`, and is
	/// counted as told: as many times in a while as a node at one address
	/// is, for each that may be a peer there ([`TOLD_EACH`]).
	fn telling(&self, to: &SocketAddr, now: u64) -> bool {
		let mut state = self.state.lock().unwrap();
		let (window, answered) = &mut state.answered;
		if *window != now / TOLD_EVERY {
			*window = now / TOLD_EVERY;
			answered.clear();
		}
		let most = TOLD_EACH.saturating_mul(self.limits.per_host as u32);
		if answered.len() >= ANSWERED_MOST && !answered.contains_key(&ban_key(to)) {
			return false;
		}
		let count = answered.entry(ban_key(to)).or_default();
		*count += 1;
		*count <= most
	}

	/// As many of `peers` as `most`, which is no more than one more than a
	/// message holds: if there are more, any of them as likely as any
	/// other, and not the same ones each time.
	fn some_of(&self, mut peers: Vec<SocketAddr>, most: usize) -> Vec<SocketAddr> {
		if peers.len() > most {
			let mut rng = self.rng.lock().unwrap();
			let random: [u8; 4 * (MAX_PEERS + 1)] = rng.bytes();
			drop(rng);
			// Each place is given one of those that are left, itself
			// among them.
			for (place, random) in random.chunks_exact(4).take(most).enumerate() {
				let random = u32::from_be_bytes(random.try_into().unwrap()) as usize;
				let left = peers.len() - place;
				peers.swap(place, place + random % left);
			}
			peers.truncate(most);
		}
		peers
	}
}

/// What this node calls itself: what the store has, or if this is the
/// first time the node runs, 32 random bytes, which are put there.
pub fn node_id(store: &mut Store) -> Result<Id, Error> {
	if let Some(id) = store.table(NODE_TABLE)?.get(NODE_ID_KEY)?
		&& let Ok(id) = Id::try_from(id.as_slice())
	{
		return Ok(id);
	}
	let id: Id = random::bytes()?;
	let mut txn = store.begin();
	txn.put(NODE_TABLE, NODE_ID_KEY, &id)?;
	txn.commit()?;
	Ok(id)
}

/// Puts `anchors` in the store as the anchors of the node, in the place
/// of those it has.
pub fn save_anchors(txn: &mut Txn, anchors: &[SocketAddr]) -> Result<(), Error> {
	let value: Vec<u8> = anchors.iter().flat_map(encode_addr).collect();
	txn.put(NODE_TABLE, ANCHORS_KEY, &value)
}

/// The anchors that the store has: none, if it has none.
pub fn load_anchors(store: &Store) -> Result<Vec<SocketAddr>, Error> {
	let value = store.table(NODE_TABLE)?.get(ANCHORS_KEY)?;
	let value = value.unwrap_or_default();
	let addrs = value.chunks_exact(ADDR_LEN);
	let addrs = addrs.map(|addr| decode_addr(addr.try_into().unwrap()));
	Ok(addrs.filter(is_v4).take(ANCHORS).collect())
}

/// Puts the peer at `addr` in the store, over what the store has of it:
/// its id, when it was last seen, and a byte that is 1 if this node has
/// itself found it by seeking it.
pub fn save(txn: &mut Txn, addr: &SocketAddr, peer: &Peer) -> Result<(), Error> {
	let mut value = [0; 41];
	value[..32].copy_from_slice(&peer.id);
	value[32..40].copy_from_slice(&peer.last_seen.to_be_bytes());
	value[40] = u8::from(peer.sought);
	txn.put(PEERS_TABLE, &encode_addr(addr), &value)
}

/// Takes the peer at `addr` out of the store.
pub fn forget(txn: &mut Txn, addr: &SocketAddr) -> Result<(), Error> {
	txn.delete(PEERS_TABLE, &encode_addr(addr))?;
	Ok(())
}

/// The peers that the store has, in the order of their addresses. What
/// is there and is not a peer is passed over, as is one at an address
/// that is not an IPv4 one. One that was put there without the last
/// byte, as all once were, is one that this node has not sought.
pub fn load(store: &Store) -> Result<Vec<(SocketAddr, Peer)>, Error> {
	let mut peers = Vec::new();
	store.table(PEERS_TABLE)?.scan(b"", &mut |key, value| {
		let addr = <&[u8; ADDR_LEN]>::try_from(key).map(decode_addr);
		if let (Ok(addr), 40 | 41) = (addr, value.len()) {
			let peer = Peer {
				id: value[..32].try_into().unwrap(),
				last_seen: u64::from_be_bytes(value[32..40].try_into().unwrap()),
				sought: value.get(40) == Some(&1),
			};
			if is_v4(&addr) {
				peers.push((addr, peer));
			}
		}
		true
	})?;
	Ok(peers)
}

#[cfg(test)]
mod test {
	use crate::message::{Cookie, Id, MAX_PEERS, Message, encode_addr};
	use crate::peers::{
		ANCHORS, ASK_EVERY, COOKIE_WINDOW, Limits, MAX_HEARD, MAX_PER_HOST, MAX_TABLE, Outcome,
		PEERS_TABLE, PING_AFTER, PING_AGAIN, Peer, Peers, RETRY_FIRST, RETRY_MOST, SAVE_EVERY,
		STRIKES_LAST, TOLD_EVERY, Tick, forget, load, load_anchors, node_id, save, save_anchors,
	};
	use crate::store::Store;
	use std::collections::VecDeque;
	use std::fs;
	use std::net::SocketAddr;

	/// A time for the tests: some window, and a little into it.
	const NOW: u64 = 1000 * COOKIE_WINDOW + 5;

	fn addr(n: u16) -> SocketAddr {
		format!("10.0.0.{}:{}", n % 250 + 1, 3000 + n)
			.parse()
			.unwrap()
	}

	/// The node numbered `n`, whose address is `addr(n)`.
	fn node(n: u16) -> Peers {
		Peers::new([n as u8; 32], [n as u8 + 100; 32])
	}

	/// The cookie that `node` gives the node at `to` at the time `now`,
	/// with any message but HELLO: what a message from there has for its
	/// echo, if `node` is to take it as from there.
	fn cookie_at(node: &Peers, to: SocketAddr, now: u64) -> Cookie {
		node.cookie(&to, now / COOKIE_WINDOW)
	}

	fn cookie(node: &Peers, to: SocketAddr) -> Cookie {
		cookie_at(node, to, NOW)
	}

	/// What the node at `from` calls itself, where a test makes no node
	/// of it: not the id of any node of the tests.
	fn id_of(from: SocketAddr) -> Id {
		[(from.port() as u8).wrapping_add(100); 32]
	}

	/// The node at `from` answers a HELLO of `node`, at the time `now`:
	/// and, having it for a peer, the PING that comes with the answer, if
	/// one does ([`super::JOIN_WITHIN`]). What came of the answer, but for
	/// that PING.
	fn answer_at(node: &Peers, from: SocketAddr, now: u64) -> Outcome {
		let Message::Hello { cookie, .. } = node.hello(&from, now) else {
			panic!("not a HELLO");
		};
		let ack = Message::HelloAck {
			id: id_of(from),
			echo: cookie,
			cookie: [0; 16],
		};
		let mut outcome = node.handle(from, ack, now);
		let ping = |(to, message): &(SocketAddr, Message)| {
			*to == from && matches!(message, Message::Ping { .. })
		};
		if let Some(at) = outcome.send.iter().position(ping) {
			let (_, Message::Ping { cookie, .. }) = outcome.send.remove(at) else {
				unreachable!("a PING");
			};
			let pong = Message::Pong {
				echo: cookie,
				cookie: [0; 16],
			};
			node.handle(from, pong, now);
		}
		outcome
	}

	/// The node at `from` comes to `node` at the time `now`: it asks for
	/// the peers, with the cookie that `node` gave it.
	fn comes(node: &Peers, from: SocketAddr, now: u64) -> Outcome {
		let get = Message::GetPeers {
			id: id_of(from),
			echo: cookie_at(node, from, now),
			cookie: [0; 16],
		};
		node.handle(from, get, now)
	}

	/// PEERS of `peers`, as the node at `from` sends it to `to`.
	fn peers_to(to: &Peers, from: SocketAddr, peers: Vec<SocketAddr>) -> Message {
		Message::Peers {
			echo: cookie(to, from),
			peers,
		}
	}

	/// Carries messages between `nodes`, each by its number, at the time
	/// `now`, until none are left to carry, beginning with `message`
	/// from `from` to `to`. What is sent to an address that is no node's
	/// is lost. Returns the names of the messages, in the order they
	/// were taken.
	fn carry_at(
		nodes: &[(u16, &Peers)],
		from: u16,
		to: SocketAddr,
		message: Message,
		now: u64,
	) -> Vec<String> {
		let mut taken = Vec::new();
		let mut queue = VecDeque::from([(addr(from), to, message)]);
		while let Some((from, to, message)) = queue.pop_front() {
			let Some((n, node)) = nodes.iter().find(|(n, _)| addr(*n) == to) else {
				continue;
			};
			taken.push(format!("{} to {}", message.name(), n));
			for (next, message) in node.handle(from, message, now).send {
				queue.push_back((to, next, message));
			}
		}
		taken
	}

	fn carry(nodes: &[(u16, &Peers)], from: u16, to: SocketAddr, message: Message) -> Vec<String> {
		carry_at(nodes, from, to, message, NOW)
	}

	/// Has the node numbered `n` look over its peers at the time `now`,
	/// and carries what it sends, and what is sent in answer. Returns
	/// what the node sent, as the name of each message and the number of
	/// the node it went to, in order, and the peers it dropped.
	fn tick(nodes: &[(u16, &Peers)], n: u16, now: u64) -> (Vec<String>, Vec<SocketAddr>) {
		let (_, node) = nodes.iter().find(|(m, _)| *m == n).unwrap();
		let Tick { send, dropped, .. } = node.tick(now);
		let mut sent: Vec<String> = send
			.iter()
			.map(|(to, message)| format!("{} to {}", message.name(), to.port() - 3000))
			.collect();
		sent.sort();
		for (to, message) in send {
			carry_at(nodes, n, to, message, now);
		}
		(sent, dropped.into_iter().map(|(addr, _)| addr).collect())
	}

	/// Nothing sent.
	const NONE: [&str; 0] = [];

	#[test]
	fn peers_banned() {
		// A peer that sends what no honest peer sends is struck: at so
		// many strikes within a while it is banned, a peer no more, nor
		// any of its host's; and none of its host is made a peer while it
		// is banned. Strikes too far apart begin the count again, and one
		// the node was told of is never struck.
		let node = node(1).with_limits(Limits {
			ban_strikes: 3,
			ban_for: 60_000,
			..Limits::default()
		});
		let (bad, same_host) = (addr(2), SocketAddr::new(addr(2).ip(), 9));
		comes(&node, bad, NOW);
		comes(&node, same_host, NOW);
		assert_eq!(node.len(), 2);
		assert_eq!(node.strike(&addr(3), NOW), None);
		// Two, and then a third too late: the count begins again.
		assert_eq!(node.strike(&bad, NOW), None);
		assert_eq!(node.strike(&bad, NOW + 1), None);
		assert_eq!(node.strike(&bad, NOW + 1 + STRIKES_LAST), None);
		assert_eq!(node.strike(&bad, NOW + 2 + STRIKES_LAST), None);
		// (The third from another port of the host counts with them.)
		let at = NOW + 3 + STRIKES_LAST;
		assert_eq!(node.strike(&same_host, at), Some(bad.ip()));
		assert_eq!((node.len(), node.banned(at)), (0, 1));
		// Not made a peer again while it is banned, at either port.
		assert!(comes(&node, bad, at).confirmed.is_none());
		assert!(comes(&node, same_host, at).confirmed.is_none());
		assert_eq!(node.len(), 0);
		// Once the ban is over, it may be.
		node.tick(at + 60_000);
		assert_eq!(node.banned(at + 60_000), 0);
		assert!(comes(&node, bad, at + 60_000).confirmed.is_some());
		// One the node was told of is never struck.
		let seed = addr(4);
		node.seed(&[seed]);
		comes(&node, seed, at + 60_000);
		for _ in 0..5 {
			assert_eq!(node.strike(&seed, at + 60_000), None);
		}
	}

	#[test]
	fn peers_banned_host_is_not_told_the_peers() {
		// A host that is banned is a peer no more, and is not made one
		// again while the ban holds: nor is it told of the peers that this
		// node has, though it ask with a cookie that it was given, as any
		// may be by a HELLO.
		let node = node(1).with_limits(Limits {
			ban_strikes: 1,
			ban_for: 60_000,
			..Limits::default()
		});
		let (good, bad) = (addr(2), addr(3));
		comes(&node, good, NOW);
		comes(&node, bad, NOW);
		assert_eq!(node.strike(&bad, NOW), Some(bad.ip()));
		assert_eq!((node.len(), node.banned(NOW)), (1, 1));
		// It sends a HELLO, and has a cookie for it.
		let hello = Message::Hello {
			id: id_of(bad),
			cookie: [7; 16],
		};
		let outcome = node.handle(bad, hello, NOW + 1);
		let Some((_, Message::HelloAck { cookie: given, .. })) = outcome.send.first() else {
			panic!("no HELLO_ACK");
		};
		// And asks for the peers with it.
		let get = Message::GetPeers {
			id: id_of(bad),
			echo: *given,
			cookie: [0; 16],
		};
		let outcome = node.handle(bad, get, NOW + 1);
		assert!(outcome.confirmed.is_none());
		assert_eq!(node.len(), 1);
		let told: Vec<&Vec<SocketAddr>> = (outcome.send.iter())
			.filter_map(|(_, message)| match message {
				Message::Peers { peers, .. } => Some(peers),
				_ => None,
			})
			.collect();
		assert!(
			told.is_empty(),
			"the banned host was told of the peers: {:?}",
			told
		);
	}

	#[test]
	fn peers_banned_host_is_not_tried_when_told_of() {
		// A host that is banned is not tried while the ban holds: not
		// though a peer, or one that it has made to be a peer, tells of
		// it, at the port that it was banned at or at any other. Else
		// the node seeks out the very host it turned away.
		let node = node(1).with_limits(Limits {
			ban_strikes: 1,
			ban_for: 60_000,
			..Limits::default()
		});
		let (good, bad) = (addr(2), addr(3));
		// The node seeks the good one, and asks it for its peers.
		assert!(answer_at(&node, good, NOW).confirmed.is_some());
		comes(&node, bad, NOW);
		assert_eq!(node.strike(&bad, NOW), Some(bad.ip()));
		assert_eq!((node.len(), node.banned(NOW)), (1, 1));
		// The good one tells of the banned host, at two ports.
		let other_port = SocketAddr::new(bad.ip(), 4000);
		let told = peers_to(&node, good, vec![bad, other_port]);
		let mut sent: Vec<SocketAddr> = (node.handle(good, told, NOW + 1).send.iter())
			.map(|(to, _)| *to)
			.collect();
		// Nor is it tried afterwards, while the ban holds.
		for second in 1..=30u64 {
			let tick = node.tick(NOW + second * 1000);
			sent.extend(tick.send.iter().map(|(to, _)| *to));
		}
		let to_banned: Vec<&SocketAddr> = (sent.iter()).filter(|to| to.ip() == bad.ip()).collect();
		assert!(
			to_banned.is_empty(),
			"the banned host was tried: {:?}",
			to_banned
		);
	}

	#[test]
	fn peers_asked_again_tell_no_more_than_a_message_holds() {
		// With more peers than a message holds, one that asks is told of
		// some of them, and not the same ones each time. But one that
		// asks again and again, as fast as it will, is not to be told of
		// them all so: else any, a peer or one the node has no room
		// for, has the whole of the node's peers in a few asks, which
		// the sample is there to keep from it.
		let a = node(0);
		let at = |n: usize| -> SocketAddr {
			format!("10.1.{}.{}:3737", n / 250, n % 250)
				.parse()
				.unwrap()
		};
		for n in 0..200 {
			assert!(comes(&a, at(n), NOW).confirmed.is_some());
		}
		let asker = at(0);
		let mut told: Vec<SocketAddr> = Vec::new();
		for _ in 0..10 {
			for (_, message) in comes(&a, asker, NOW + 1).send {
				if let Message::Peers { peers, .. } = message {
					told.extend(peers);
				}
			}
		}
		told.sort();
		told.dedup();
		assert!(
			told.len() <= MAX_PEERS,
			"one that asked ten times at once was told of {} of 199 peers",
			told.len()
		);
	}

	#[test]
	fn peers_handshake() {
		let (a, b) = (node(1), node(2));
		assert!(a.is_empty());

		// Step by step: a makes itself known to b.
		let hello = a.hello(&addr(2), NOW);
		let outcome = b.handle(addr(1), hello, NOW);
		// Nothing is kept of a yet.
		assert_eq!(outcome.confirmed, None);
		assert!(!outcome.save);
		assert!(b.is_empty());
		let send = outcome.send;
		assert_eq!(send.len(), 1);
		assert_eq!(send[0].0, addr(1));
		assert_eq!(send[0].1.name(), "HELLO_ACK");

		let outcome = a.handle(addr(2), send[0].1.clone(), NOW);
		let confirmed = outcome.confirmed.unwrap();
		// It is one that a sought, and found.
		let seen = Peer {
			id: [2; 32],
			last_seen: NOW,
			sought: true,
		};
		assert_eq!(confirmed.addr, addr(2));
		assert_eq!(confirmed.peer, seen);
		assert!(confirmed.new);
		// A new peer is put in the store.
		assert!(outcome.save);
		assert_eq!(a.peers(), [(addr(2), seen)]);
		// And it is asked whether it has a for a peer, as a PING asks.
		let send = outcome.send;
		assert_eq!(send.len(), 2);
		assert_eq!(send[0].0, addr(2));
		assert_eq!(send[0].1.name(), "GET_PEERS");
		assert_eq!((send[1].0, send[1].1.name()), (addr(2), "PING"));

		let outcome = b.handle(addr(1), send[0].1.clone(), NOW);
		let confirmed = outcome.confirmed.unwrap();
		assert_eq!(
			(confirmed.addr, confirmed.peer.id, confirmed.new),
			(addr(1), [1; 32], true)
		);
		// And a is one that came to b.
		assert!(!confirmed.peer.sought);
		assert!(outcome.save);
		assert_eq!(b.len(), 1);
		// b knows no peer but a, and a is not told of itself.
		// It has the cookie that a gave b for its echo.
		assert_eq!(outcome.send, [(addr(1), peers_to(&a, addr(2), vec![]))]);

		// a tells b of its own in return, which are none but b, with the
		// cookie that b gave a; and that is the end of it.
		let outcome = a.handle(addr(2), outcome.send[0].1.clone(), NOW);
		assert_eq!(outcome.send, [(addr(2), peers_to(&b, addr(1), vec![]))]);
		assert_eq!(outcome.confirmed, None);
		let outcome = b.handle(addr(1), outcome.send[0].1.clone(), NOW);
		assert_eq!(outcome, Outcome::default());

		// Again, later: they are peers already, and are seen anew.
		let hello = a.hello(&addr(2), NOW + 7);
		let taken = carry(&[(1, &a), (2, &b)], 1, addr(2), hello);
		assert_eq!(
			taken,
			[
				"HELLO to 2",
				"HELLO_ACK to 1",
				"GET_PEERS to 2",
				"PEERS to 1",
				"PEERS to 2"
			]
		);
		assert_eq!((a.len(), b.len()), (1, 1));
	}

	#[test]
	fn peers_seen_again() {
		let (a, b) = (node(1), node(2));
		let hello = a.hello(&addr(2), NOW);
		let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
		assert!(a.handle(addr(2), ack.clone(), NOW).confirmed.unwrap().new);
		let outcome = a.handle(addr(2), ack.clone(), NOW + 9);
		let again = outcome.confirmed.unwrap();
		assert!(!again.new && !again.asking);
		assert_eq!(again.peer.last_seen, NOW + 9);
		assert_eq!(a.peers()[0].1.last_seen, NOW + 9);
		// It was put in the store a moment ago, and is not again until
		// some time has gone by.
		assert!(!outcome.save);
		let later = NOW + SAVE_EVERY;
		assert!(!a.handle(addr(2), ack.clone(), later - 1).save);
		assert!(a.handle(addr(2), ack.clone(), later).save);
		assert!(!a.handle(addr(2), ack, later + 1).save);
	}

	#[test]
	fn peers_spread() {
		// c makes itself known to b, which knows a: c is told of a, and
		// makes itself known there too.
		let (a, b, c) = (node(1), node(2), node(3));
		let nodes = [(1, &a), (2, &b), (3, &c)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		assert_eq!((a.len(), b.len(), c.len()), (1, 1, 0));

		let taken = carry(&nodes, 3, addr(2), c.hello(&addr(2), NOW));
		assert_eq!(
			taken,
			[
				"HELLO to 2",
				"HELLO_ACK to 3",
				"GET_PEERS to 2",
				"PING to 2",
				"PEERS to 3",
				"PONG to 3",
				"HELLO to 1",
				"PEERS to 2",
				"HELLO_ACK to 3",
				"GET_PEERS to 1",
				"PING to 1",
				"PEERS to 3",
				"PONG to 3",
				"PEERS to 1"
			]
		);
		assert_eq!((a.len(), b.len(), c.len()), (2, 2, 2));
		let mut known: Vec<SocketAddr> = c.peers().into_iter().map(|(addr, _)| addr).collect();
		known.sort();
		assert_eq!(known, [addr(1), addr(2)]);
		// a told c of b, which c knew already: nothing more was sent.
	}

	#[test]
	fn peers_not_proven() {
		let (a, b) = (node(1), node(2));
		let hello = a.hello(&addr(2), NOW);
		let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
		let Message::HelloAck { id, cookie, .. } = ack.clone() else {
			panic!("not a HELLO_ACK");
		};

		// An echo that is not the cookie that was sent.
		let bad = Message::HelloAck {
			id,
			echo: [0; 16],
			cookie,
		};
		assert_eq!(a.handle(addr(2), bad, NOW), Outcome::default());
		// The cookie, from another address than it was sent to.
		assert_eq!(a.handle(addr(9), ack.clone(), NOW), Outcome::default());
		let other_port: SocketAddr = "10.0.0.3:9999".parse().unwrap();
		assert_eq!(a.handle(other_port, ack.clone(), NOW), Outcome::default());
		// The cookie, when it is too old.
		let old = NOW + 2 * COOKIE_WINDOW;
		assert_eq!(a.handle(addr(2), ack.clone(), old), Outcome::default());
		assert!(a.is_empty());
		// It is good in the window after the one it was made in.
		let next = NOW + COOKIE_WINDOW;
		assert!(a.handle(addr(2), ack.clone(), next).confirmed.is_some());

		// The same of the cookie that b sent.
		let get = |echo| Message::GetPeers {
			id: [1; 32],
			echo,
			cookie: [0; 16],
		};
		assert_eq!(b.handle(addr(1), get([0; 16]), NOW), Outcome::default());
		assert_eq!(b.handle(addr(9), get(cookie), NOW), Outcome::default());
		assert_eq!(b.handle(addr(1), get(cookie), old), Outcome::default());
		assert!(b.is_empty());
		// One that asks for the peers comes to be a peer: and asks again,
		// a peer already, as one does that was stopped and started again,
		// which is told of both times.
		let came = b.handle(addr(1), get(cookie), NOW).confirmed.unwrap();
		assert!(came.new && came.asking);
		let again = b.handle(addr(1), get(cookie), NOW).confirmed.unwrap();
		assert!(!again.new && again.asking);

		// A cookie is of one node: another, with another secret, makes
		// another for the same address and time.
		let c = Peers::new([1; 32], [200; 32]);
		assert_ne!(c.hello(&addr(2), NOW), a.hello(&addr(2), NOW));
		assert_ne!(a.hello(&addr(2), NOW), a.hello(&addr(3), NOW));
		assert_ne!(a.hello(&addr(2), NOW), a.hello(&addr(2), next));
	}

	#[test]
	fn peers_not_asked() {
		// PEERS is taken once from a peer that was asked, and from no
		// other.
		let (a, b) = (node(1), node(2));
		let peers = peers_to(&a, addr(2), vec![addr(7), addr(8)]);
		assert_eq!(a.handle(addr(2), peers.clone(), NOW), Outcome::default());

		let hello = a.hello(&addr(2), NOW);
		let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
		a.handle(addr(2), ack, NOW);
		assert_eq!(a.handle(addr(9), peers.clone(), NOW), Outcome::default());
		// Nor from the peer that was asked, without a cookie that this
		// node gave it: it may be from another, that gives the address
		// of the peer as its own. The peer is awaited still.
		let told = vec![addr(5), addr(6)];
		for echo in [[0; 16], cookie(&a, addr(9)), cookie(&b, addr(1))] {
			let forged = Message::Peers {
				echo,
				peers: told.clone(),
			};
			assert_eq!(a.handle(addr(2), forged, NOW), Outcome::default());
		}
		let outcome = a.handle(addr(2), peers.clone(), NOW);
		assert_eq!(outcome.confirmed, None);
		assert_eq!(
			outcome.send,
			[
				(addr(7), a.hello(&addr(7), NOW)),
				(addr(8), a.hello(&addr(8), NOW)),
				// And b is told of the peers of a, which are none but b.
				(addr(2), peers_to(&b, addr(1), vec![]))
			]
		);
		assert_eq!(a.handle(addr(2), peers, NOW), Outcome::default());
	}

	#[test]
	fn peers_self() {
		// A node that is told of its own address does not become its own
		// peer, and does not go on trying.
		let a = node(1);
		a.seed(&[addr(1)]);
		let nodes = [(1, &a)];
		assert_eq!(tick(&nodes, 1, NOW).0, ["HELLO to 1"]);
		assert!(a.is_empty());
		// The HELLO was not answered. The address is tried still, as any
		// that the node is told of.
		assert_eq!(a.known_len(), 1);
		assert_eq!(tick(&nodes, 1, NOW + RETRY_FIRST).0, ["HELLO to 1"]);

		// Nor is anything done about a HELLO with the id of the node:
		// any may send one, as from any address, and no address that the
		// node tries is given up for it.
		a.seed(&[addr(2)]);
		let Message::Hello { id, cookie } = a.hello(&addr(2), NOW) else {
			panic!("not a HELLO");
		};
		let forged = Message::Hello { id, cookie };
		assert_eq!(a.handle(addr(2), forged, NOW), Outcome::default());
		assert_eq!(a.known_len(), 2);
		let (sent, _) = tick(&nodes, 1, NOW + 3 * RETRY_FIRST);
		assert_eq!(sent, ["HELLO to 1", "HELLO to 2"]);

		// And an answer with the id of the node makes no peer.
		let ack = Message::HelloAck {
			id,
			echo: cookie,
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(2), ack, NOW), Outcome::default());
		assert!(a.is_empty());
	}

	#[test]
	fn peers_sought() {
		// A node that comes to this one is given a cookie, and is not a
		// peer that this node sought for sending it back as the answer to
		// a HELLO: that is taken only with the cookie that a HELLO has.
		let a = node(1).with_limits(Limits {
			live: 5,
			outbound: 2,
			..Limits::default()
		});
		let stranger = node(9);
		let hello = stranger.hello(&addr(1), NOW);
		let ack = a.handle(addr(9), hello, NOW).send.remove(0).1;
		let Message::HelloAck { cookie: given, .. } = ack else {
			panic!("not a HELLO_ACK");
		};
		assert_eq!(given, cookie(&a, addr(9)));
		let forged = Message::HelloAck {
			id: [9; 32],
			echo: given,
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(9), forged, NOW), Outcome::default());
		assert!(a.is_empty());

		// Nor is the cookie of a HELLO taken with any other message.
		let Message::Hello { cookie: sought, .. } = a.hello(&addr(9), NOW) else {
			panic!("not a HELLO");
		};
		assert_ne!(sought, given);
		let get = Message::GetPeers {
			id: [9; 32],
			echo: sought,
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(9), get, NOW), Outcome::default());
		let pong = Message::Pong {
			echo: sought,
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(9), pong, NOW), Outcome::default());
		let peers = Message::Peers {
			echo: sought,
			peers: vec![addr(7)],
		};
		assert_eq!(a.handle(addr(9), peers, NOW), Outcome::default());

		// With the cookie it was given, it is a peer that came: and so
		// the two that the node seeks are still to be found.
		assert!(comes(&a, addr(9), NOW).confirmed.is_some());
		a.know(&[
			(addr(2), NOW, true),
			(addr(3), NOW, true),
			(addr(4), NOW, true),
		]);
		assert_eq!(a.tick(NOW).send.len(), 2);
	}

	#[test]
	fn peers_came_not_sought_by_old_hello() {
		// A node that came to this one, and then goes quiet, is sent
		// HELLO as it is pinged, to begin with it again. When it is
		// dropped for its silence, the cookie of that HELLO is good a
		// while yet: but it is not to make the one that came a peer that
		// this node sought, ahead of those that the node prefers. Only
		// what the node tries of its own choosing is sought.
		let node = node(1);
		let came = addr(9);
		assert!(comes(&node, came, NOW).confirmed.is_some());
		assert!(!node.peers()[0].1.sought);

		// It is quiet, and the node pings it, and sends HELLO, until it
		// drops it.
		let mut hello = None;
		let mut at = NOW;
		loop {
			at += 1000;
			let Tick { send, dropped, .. } = node.tick(at);
			for (to, message) in send {
				if let (true, Message::Hello { cookie, .. }) = (to == came, message) {
					hello = Some(cookie);
				}
			}
			if dropped.iter().any(|(addr, _)| *addr == came) {
				break;
			}
			assert!(at < NOW + 10 * PING_AFTER, "never dropped");
		}
		let hello = hello.expect("no HELLO was sent to the one that came");
		assert!(node.is_empty());

		// A moment after, it answers the old HELLO.
		let ack = Message::HelloAck {
			id: id_of(came),
			echo: hello,
			cookie: [0; 16],
		};
		node.handle(came, ack, at + 1000);
		let sought: Vec<_> = node.peers().into_iter().filter(|(_, p)| p.sought).collect();
		assert!(
			sought.is_empty(),
			"one that came to the node was made a peer it sought, by an old HELLO: {:?}",
			sought.iter().map(|(addr, _)| addr).collect::<Vec<_>>()
		);
	}

	/// The node at `from` answers a PING of `node`, or shows itself there
	/// as an answer would, at the time `now`.
	fn pong_at(node: &Peers, from: SocketAddr, now: u64) -> Outcome {
		let pong = Message::Pong {
			echo: cookie_at(node, from, now),
			cookie: [0; 16],
		};
		node.handle(from, pong, now)
	}

	#[test]
	fn peers_came_not_sought_by_asking_hello() {
		// Not only the HELLO that goes with a PING: every peer, the one
		// that came among them, is sent HELLO now and then, to be asked
		// for its peers. One that came, and answers every PING, and is
		// never sent HELLO with one, has the cookie of that HELLO all
		// the same; and when it goes quiet and is dropped, that cookie
		// too is not to make it a peer that this node sought.
		let node = node(1);
		let came = addr(9);
		assert!(comes(&node, came, NOW).confirmed.is_some());

		// It is there each second, until it is asked for its peers.
		let mut asking = None;
		let mut at = NOW;
		while asking.is_none() {
			at += 1000;
			let Tick { send, .. } = node.tick(at);
			let to_it: Vec<&Message> = (send.iter())
				.filter(|(to, _)| *to == came)
				.map(|(_, message)| message)
				.collect();
			assert!(
				to_it.iter().all(|message| message.name() != "PING"),
				"the one that came was pinged though it is there"
			);
			for message in to_it {
				if let Message::Hello { cookie, .. } = message {
					asking = Some(*cookie);
				}
			}
			pong_at(&node, came, at);
			assert!(at < NOW + 2 * ASK_EVERY, "never asked for its peers");
		}
		let asking = asking.unwrap();

		// And now it is quiet, until it is dropped.
		loop {
			at += 1000;
			if node.tick(at).dropped.iter().any(|(addr, _)| *addr == came) {
				break;
			}
			assert!(at < NOW + 2 * ASK_EVERY, "never dropped");
		}
		assert!(node.is_empty());

		// A moment after, it answers the HELLO that asked for its peers.
		let ack = Message::HelloAck {
			id: id_of(came),
			echo: asking,
			cookie: [0; 16],
		};
		node.handle(came, ack, at + 1000);
		let sought: Vec<_> = node.peers().into_iter().filter(|(_, p)| p.sought).collect();
		assert!(
			sought.is_empty(),
			"one that came to the node was made a peer it sought, by the HELLO that asked for its peers: {:?}",
			sought.iter().map(|(addr, _)| addr).collect::<Vec<_>>()
		);
	}

	#[test]
	fn peers_came_not_sought_after_making_room() {
		// A peer that came need not go quiet to be dropped: it makes room
		// for one that comes from another network, when those that came
		// are crowded in its own. Nor is it pinged, nor sent HELLO with a
		// PING; but it was asked for its peers, by a HELLO whose cookie is
		// good a while yet. That is not to make it a peer that this node
		// sought, the moment after it made room.
		let node = node(1).with_limits(Limits {
			live: 4,
			outbound: 2,
			..Limits::default()
		});
		let (first, last) = (public(1, 1), public(1, 2));
		assert!(comes(&node, first, NOW).confirmed.is_some());
		assert!(comes(&node, last, NOW + 1).confirmed.is_some());

		// Both are there, and are asked for their peers.
		let mut asking = None;
		let mut at = NOW;
		while asking.is_none() {
			at += 1000;
			for (to, message) in node.tick(at).send {
				if let (true, Message::Hello { cookie, .. }) = (to == last, message) {
					asking = Some(cookie);
				}
			}
			pong_at(&node, first, at);
			pong_at(&node, last, at);
			assert!(at < NOW + 2 * ASK_EVERY, "never asked for its peers");
		}
		let asking = asking.unwrap();

		// Another comes from another network, and the last to come makes
		// room for it.
		let outcome = comes(&node, public(2, 1), at + 1000);
		assert!(outcome.confirmed.is_some());
		assert_eq!(outcome.dropped.map(|(addr, _)| addr), Some(last));

		// At once it answers the HELLO that asked for its peers.
		let ack = Message::HelloAck {
			id: id_of(last),
			echo: asking,
			cookie: [0; 16],
		};
		node.handle(last, ack, at + 2000);
		let sought: Vec<_> = node.peers().into_iter().filter(|(_, p)| p.sought).collect();
		assert!(
			sought.is_empty(),
			"one that made room was made a peer the node sought, by an old HELLO: {:?}",
			sought.iter().map(|(addr, _)| addr).collect::<Vec<_>>()
		);
	}

	#[test]
	fn peers_came_not_anchor_by_old_hello() {
		// It is not the mark alone: one that came, and is dropped, and
		// answers an old HELLO, is not to take one of the places of those
		// that the node seeks, nor so to come to be an anchor, which is
		// tried first when the node starts again.
		let node = node(1).with_limits(Limits {
			outbound: 1,
			..Limits::default()
		});
		let came = addr(9);
		assert!(comes(&node, came, NOW).confirmed.is_some());
		let mut hello = None;
		let mut at = NOW;
		loop {
			at += 1000;
			let Tick { send, dropped, .. } = node.tick(at);
			for (to, message) in send {
				if let (true, Message::Hello { cookie, .. }) = (to == came, message) {
					hello = Some(cookie);
				}
			}
			if dropped.iter().any(|(addr, _)| *addr == came) {
				break;
			}
			assert!(at < NOW + 10 * PING_AFTER, "never dropped");
		}
		let ack = Message::HelloAck {
			id: id_of(came),
			echo: hello.expect("no HELLO was sent to the one that came"),
			cookie: [0; 16],
		};
		node.handle(came, ack, at + 1000);

		// The one place that the node seeks a peer for is free still: one
		// that the node has found before, and tries now, is taken there.
		let anchors = node.tick(at + 1001).anchors;
		assert!(
			anchors
				.as_ref()
				.is_none_or(|anchors| !anchors.contains(&came)),
			"one that came to the node was made an anchor, by an old HELLO: {:?}",
			anchors
		);
		node.know(&[(addr(5), at, true)]);
		node.tick(at + 1002);
		let found = answer_at(&node, addr(5), at + 1003);
		assert!(
			found.confirmed.is_some(),
			"the place of a peer the node seeks was taken by one that came to it, by an old HELLO"
		);
	}

	#[test]
	fn peers_full() {
		// With as many peers as are kept, no more are taken, and those
		// that are told of them are told of no more than a message holds.
		let a = node(0);
		let looked_at = [
			0,
			1,
			63,
			64,
			65,
			500,
			MAX_TABLE - 1,
			MAX_TABLE,
			MAX_TABLE + 4,
		];
		for n in 0..MAX_TABLE + 5 {
			let from: SocketAddr = format!("10.1.{}.{}:3737", n / 250, n % 250)
				.parse()
				.unwrap();
			// Most of them answer a HELLO of this node. Now and then one
			// asks for the peers, which are looked at.
			if !looked_at.contains(&n) {
				let outcome = answer_at(&a, from, NOW);
				assert_eq!(outcome.confirmed.is_some(), n < MAX_TABLE);
				assert_eq!(outcome.send.len(), if n < MAX_TABLE { 1 } else { 0 });
				continue;
			}
			let outcome = comes(&a, from, NOW);
			assert_eq!(outcome.confirmed.is_some(), n < MAX_TABLE);
			let Message::Peers { peers, .. } = &outcome.send[0].1 else {
				panic!("not PEERS");
			};
			assert_eq!(peers.len(), n.min(64));
			assert!(!peers.contains(&from));
			// None of them twice.
			let mut once = peers.clone();
			once.sort();
			once.dedup();
			assert_eq!(once.len(), peers.len());
		}
		assert_eq!(a.len(), MAX_TABLE);

		// Which of them a node is told of is the same in a while, and not
		// the same from one while to the next.
		let from: SocketAddr = "10.2.0.1:3737".parse().unwrap();
		let (first, again) = (a.sample(&from, NOW), a.sample(&from, NOW + 1));
		assert_eq!(first, again);
		let second = a.sample(&from, NOW + TOLD_EVERY);
		assert_eq!((first.len(), second.len()), (MAX_PEERS, MAX_PEERS));
		assert_ne!(first, second);
		// And in time it is told of them all, or nearly.
		let mut told: Vec<SocketAddr> = (0..200)
			.flat_map(|n| a.sample(&from, NOW + n * TOLD_EVERY))
			.collect();
		told.sort();
		told.dedup();
		assert!(told.len() > MAX_TABLE * 9 / 10, "{}", told.len());
	}

	#[test]
	fn peers_asked_again_and_again_not_sent_many_times_the_bytes() {
		// A node with more peers than a message holds: so that what it
		// tells of them is as long as a PEERS can be.
		let a = node(0);
		for n in 0..MAX_PEERS + 6 {
			let from: SocketAddr = format!("10.1.0.{}:3737", n + 1).parse().unwrap();
			assert!(answer_at(&a, from, NOW).confirmed.is_some());
		}
		// One address asks for the peers a thousand times in a second,
		// each time with the cookie that it was given: as a node does
		// once, when it comes, and then every five minutes.
		let from: SocketAddr = "10.2.0.1:3737".parse().unwrap();
		let (mut came, mut sent, mut told) = (0, 0, 0);
		for n in 0..1000 {
			let now = NOW + n;
			let get = Message::GetPeers {
				id: id_of(from),
				echo: cookie_at(&a, from, now),
				cookie: [0; 16],
			};
			came += get.encode().len();
			for (to, message) in a.handle(from, get, now).send {
				assert_eq!(to, from);
				told += usize::from(matches!(message, Message::Peers { .. }));
				sent += message.encode().len();
			}
		}
		// It is answered, and told of the peers.
		assert!(told > 0, "the one that asked was not told of the peers");
		// But the node is not had to send many times what it is sent:
		// which is more than it sends of all else at its pace, and fills
		// the way out of it.
		assert!(
			sent <= came,
			"{} bytes of asking, from one address in a second, were answered with {} bytes: {} PEERS",
			came,
			sent,
			told
		);
	}

	#[test]
	fn peers_hello_answered_again_and_again_not_sent_many_times_the_bytes() {
		// A node with more peers than a message holds, and one more that
		// came to it, as any node may.
		let a = node(0);
		for n in 0..MAX_PEERS + 6 {
			let from: SocketAddr = format!("10.1.0.{}:3737", n + 1).parse().unwrap();
			assert!(answer_at(&a, from, NOW).confirmed.is_some());
		}
		let from: SocketAddr = "10.2.0.1:3737".parse().unwrap();
		assert!(comes(&a, from, NOW).confirmed.is_some());
		// After a while the node begins again with it, as it does with
		// every peer: with a HELLO, whose cookie holds for a minute or
		// two.
		let later = NOW + ASK_EVERY;
		let hellos = a.tick(later).send.into_iter();
		let mut hellos = hellos.filter_map(|(to, message)| match message {
			Message::Hello { cookie, .. } if to == from => Some(cookie),
			_ => None,
		});
		let hello = hellos.next().expect("a HELLO to the peer");
		// The peer answers that one HELLO a thousand times in a second,
		// and each time it is asked for its peers it tells of none: an
		// honest peer answers once, and is told of the peers in return
		// once. No GET_PEERS is sent to the node at all.
		let (mut came, mut sent, mut told) = (0, 0, 0);
		for n in 0..1000 {
			let now = later + n;
			let ack = Message::HelloAck {
				id: id_of(from),
				echo: hello,
				cookie: [0; 16],
			};
			let none = Message::Peers {
				echo: cookie_at(&a, from, now),
				peers: Vec::new(),
			};
			for message in [ack, none] {
				came += message.encode().len();
				for (to, message) in a.handle(from, message, now).send {
					assert_eq!(to, from);
					told += usize::from(matches!(message, Message::Peers { .. }));
					sent += message.encode().len();
				}
			}
		}
		// It is told of the peers in return, as a peer that is asked is.
		assert!(
			told > 0,
			"the peer that was asked was not told of the peers"
		);
		// But not each time: the node is not had to send many times what
		// it is sent by this way either.
		assert!(
			sent <= came,
			"{} bytes of answers to one HELLO, from one peer in a second, were answered with {} \
			 bytes: {} PEERS",
			came,
			sent,
			told
		);
	}

	#[test]
	fn peers_asked_from_many_ports_of_a_host_not_sent_many_times_the_bytes() {
		// A node with more peers than a message holds.
		let a = node(0);
		for n in 0..MAX_PEERS + 6 {
			let from: SocketAddr = format!("10.1.0.{}:3737", n + 1).parse().unwrap();
			assert!(answer_at(&a, from, NOW).confirmed.is_some());
		}
		// One host comes from a thousand ports in a second, one after
		// another: from each it says HELLO, as any address may, and asks
		// for the peers once, with the cookie that it is given there. No
		// address of it asks twice, and all but a few of them are no
		// peers, a host having only so many.
		let (mut came, mut sent, mut told) = (0, 0, 0);
		for port in 0..1000u16 {
			let from: SocketAddr = format!("10.2.0.1:{}", 10_000 + port).parse().unwrap();
			let now = NOW + u64::from(port);
			let hello = Message::Hello {
				id: [9; 32],
				cookie: [0; 16],
			};
			came += hello.encode().len();
			let mut given = None;
			for (to, message) in a.handle(from, hello, now).send {
				assert_eq!(to, from);
				sent += message.encode().len();
				if let Message::HelloAck { cookie, .. } = message {
					given = Some(cookie);
				}
			}
			let get = Message::GetPeers {
				id: [9; 32],
				echo: given.expect("a HELLO_ACK"),
				cookie: [0; 16],
			};
			came += get.encode().len();
			for (to, message) in a.handle(from, get, now).send {
				assert_eq!(to, from);
				told += usize::from(matches!(message, Message::Peers { .. }));
				sent += message.encode().len();
			}
		}
		assert!(a.len() <= MAX_PEERS + 6 + MAX_PER_HOST);
		// The host is answered, and told of the peers.
		assert!(told > 0, "the host that asked was not told of the peers");
		// But it is one host, whatever ports it asks from: and the node
		// is not had to send it many times what it is sent.
		assert!(
			sent <= came,
			"{} bytes of asking, from {} ports of one host in a second, were answered with {} \
			 bytes: {} PEERS",
			came,
			1000,
			sent,
			told
		);
	}

	#[test]
	fn peers_tried() {
		// An address that the node is told of is tried at the first
		// tick, and if it does not answer, again and again, each time
		// after twice as long, and at last every five minutes, for ever.
		let a = node(1);
		a.seed(&[addr(2)]);
		// It is known of, and is not a peer.
		assert_eq!((a.known_len(), a.len()), (1, 0));
		let nodes = [(1, &a)];
		let mut tried = Vec::new();
		for second in 0..=2000u64 {
			let (sent, dropped) = tick(&nodes, 1, NOW + second * 1000);
			assert!(dropped.is_empty());
			if !sent.is_empty() {
				assert_eq!(sent, ["HELLO to 2"]);
				tried.push(second);
			}
		}
		assert_eq!(
			tried,
			[0, 2, 6, 14, 30, 62, 126, 254, 510, 810, 1110, 1410, 1710]
		);
		assert_eq!(RETRY_FIRST, 2000);
		assert_eq!(RETRY_MOST, 300_000);

		// When it answers at last, it is a peer, and is tried no more.
		let b = node(2);
		let nodes = [(1, &a), (2, &b)];
		let now = NOW + 2010 * 1000;
		assert_eq!(tick(&nodes, 1, now).0, ["HELLO to 2"]);
		assert_eq!((a.known_len(), a.len()), (1, 1));
		assert_eq!(tick(&nodes, 1, now + 1000).0, NONE);
		assert_eq!(tick(&nodes, 1, now + 20_000).0, NONE);
	}

	#[test]
	fn peers_known() {
		// The peers of the last time the node ran are known of, and are
		// tried as those it is told of are; they are not peers until
		// they answer.
		let (a, b) = (node(1), node(2));
		assert_eq!((a.known_len(), a.len()), (0, 0));
		a.know(&[
			(addr(2), NOW, true),
			(addr(3), NOW, true),
			(addr(2), NOW, true),
		]);
		a.seed(&[addr(3)]);
		assert_eq!((a.known_len(), a.len()), (2, 0));
		let nodes = [(1, &a), (2, &b)];
		assert_eq!(tick(&nodes, 1, NOW).0, ["HELLO to 2", "HELLO to 3"]);
		assert_eq!((a.known_len(), a.len()), (2, 1));
		// The one that did not answer is tried again, and the other not.
		assert_eq!(tick(&nodes, 1, NOW + 1000).0, NONE);
		assert_eq!(tick(&nodes, 1, NOW + 2000).0, ["HELLO to 3"]);

		// One that was not known of is, once it has answered.
		let c = node(4);
		carry(&[(1, &a), (4, &c)], 1, addr(4), a.hello(&addr(4), NOW));
		assert_eq!((a.known_len(), a.len()), (3, 2));
		assert_eq!((c.known_len(), c.len()), (1, 1));
		// A peer is not tried for being told of again.
		a.know(&[(addr(2), NOW, true)]);
		a.seed(&[addr(4)]);
		assert_eq!((a.known_len(), a.len()), (3, 2));
		assert_eq!(tick(&nodes, 1, NOW + 3000).0, NONE);
	}

	#[test]
	fn peers_heard() {
		// An address that a peer told of is tried at once and then as
		// any other, but not for ever: when it has been tried as seldom
		// as anything is, it is given up.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let hello = a.hello(&addr(2), NOW);
		let again = b.handle(addr(1), hello, NOW).send.remove(0).1;
		a.handle(addr(2), again, NOW);
		let peers = peers_to(&a, addr(2), vec![addr(7)]);
		let outcome = a.handle(addr(2), peers, NOW);
		assert_eq!(outcome.send[0], (addr(7), a.hello(&addr(7), NOW)));
		assert_eq!(outcome.send.len(), 2);
		// It is not among the peers that are known of.
		assert_eq!((a.known_len(), a.len()), (1, 1));

		let mut tried = Vec::new();
		for second in 1..=2000u64 {
			let now = NOW + second * 1000;
			if a.tick(now).send.iter().any(|(to, _)| *to == addr(7)) {
				tried.push(second);
			}
		}
		assert_eq!(tried, [2, 6, 14, 30, 62, 126, 254, 510]);

		// No more of them are tried at once on the word of one peer than
		// a message holds, however often it tells of more.
		let c = node(3);
		carry(&[(1, &a), (3, &c)], 3, addr(1), c.hello(&addr(1), NOW));
		let mut sent = 0;
		for batch in 0..20u16 {
			let hello = c.hello(&addr(1), NOW);
			let ack = a.handle(addr(3), hello, NOW).send.remove(0).1;
			let get = c.handle(addr(1), ack, NOW).send.remove(0).1;
			assert_eq!(get.name(), "GET_PEERS");
			let peers: Vec<SocketAddr> = (0..64u16)
				.map(|n| format!("10.9.{}.{}:1", batch, n).parse().unwrap())
				.collect();
			let outcome = c.handle(addr(1), peers_to(&c, addr(1), peers), NOW);
			let hellos = outcome.send.iter().filter(|(_, m)| m.name() == "HELLO");
			sent += hellos.count();
		}
		assert_eq!(sent, MAX_PEERS);
		// Another peer, at another host, may tell of as many again.
		let d = node(4);
		carry(&[(3, &c), (4, &d)], 3, addr(4), c.hello(&addr(4), NOW));
		for _ in 0..2 {
			let hello = c.hello(&addr(4), NOW);
			let ack = d.handle(addr(3), hello, NOW).send.remove(0).1;
			c.handle(addr(4), ack, NOW);
			let peers: Vec<SocketAddr> = (0..64u16)
				.map(|n| format!("10.6.{}.{}:1", n, sent).parse().unwrap())
				.collect();
			let outcome = c.handle(addr(4), peers_to(&c, addr(4), peers), NOW);
			let hellos = outcome.send.iter().filter(|(_, m)| m.name() == "HELLO");
			sent += hellos.count();
		}
		assert_eq!(sent, 2 * MAX_PEERS);

		// Nor than there is room for in all, which unless another number
		// is set is for many: and with room for none, what a peer tells
		// of is not tried at all.
		assert_eq!(Limits::default().unconfirmed, MAX_HEARD);
		for room in [3, 0] {
			let c = node(3).with_limits(Limits {
				unconfirmed: room,
				..Limits::default()
			});
			let hello = c.hello(&addr(1), NOW);
			let ack = a.handle(addr(3), hello, NOW).send.remove(0).1;
			c.handle(addr(1), ack, NOW);
			let peers: Vec<SocketAddr> = (0..10u16)
				.map(|n| format!("10.8.0.{}:1", n).parse().unwrap())
				.collect();
			let outcome = c.handle(addr(1), peers_to(&c, addr(1), peers), NOW);
			let hellos = outcome.send.iter().filter(|(_, m)| m.name() == "HELLO");
			assert_eq!(hellos.count(), room);
		}
	}

	#[test]
	fn peers_expects() {
		// What the node has reason to hear: a message with a cookie that
		// it sent to that address, a HELLO from an address that it knows,
		// and a PING from a peer. Not a HELLO from an address it knows
		// nothing of, nor what has a cookie that is not its own.
		let (a, b) = (node(1), node(2));
		let hello = a.hello(&addr(2), NOW);
		assert!(!b.expects(&addr(1), &hello, NOW));
		let ack = b.handle(addr(1), hello.clone(), NOW).send.remove(0).1;
		assert!(a.expects(&addr(2), &ack, NOW));
		assert!(!a.expects(&addr(9), &ack, NOW));
		let get = a.handle(addr(2), ack, NOW).send.remove(0).1;
		assert!(b.expects(&addr(1), &get, NOW));
		assert!(!b.expects(&addr(9), &get, NOW));
		let peers = b.handle(addr(1), get, NOW).send.remove(0).1;
		assert!(a.expects(&addr(2), &peers, NOW));
		// Each is the other's peer now: and a HELLO from one is heard.
		assert!(b.expects(&addr(1), &hello, NOW));
		assert!(!b.expects(&addr(9), &hello, NOW));
		let forged = Message::Peers {
			echo: [7; 16],
			peers: Vec::new(),
		};
		assert!(!a.expects(&addr(2), &forged, NOW));
		let ping = |echo| Message::Ping {
			cookie: [0; 16],
			echo,
		};
		assert!(b.expects(&addr(1), &ping([7; 16]), NOW));
		assert!(!b.expects(&addr(9), &ping([7; 16]), NOW));
		let pong = |echo| Message::Pong {
			cookie: [0; 16],
			echo,
		};
		assert!(!b.expects(&addr(1), &pong([7; 16]), NOW));
		assert!(b.expects(&addr(1), &pong(cookie(&b, addr(1))), NOW));
		// An address that the node tries is one that it knows.
		a.seed(&[addr(5)]);
		assert!(a.expects(&addr(5), &hello, NOW));
		// And a message of the chain is not the peers' to say.
		let get = Message::GetHeaders {
			echo: cookie(&b, addr(1)),
			from: 1,
			count: 1,
		};
		assert!(!b.expects(&addr(1), &get, NOW));
	}

	#[test]
	fn peers_heard_shared() {
		// With room for no more of what peers tell of, what another peer
		// tells of makes room for itself among what the peer that told
		// of the most did: until each has told of as many.
		let (a, b) = (node(1), node(2));
		let c = node(3).with_limits(Limits {
			unconfirmed: 4,
			..Limits::default()
		});
		for (peer, at) in [(&a, addr(1)), (&b, addr(2))] {
			let hello = c.hello(&at, NOW);
			let ack = peer.handle(addr(3), hello, NOW).send.remove(0).1;
			c.handle(at, ack, NOW);
		}
		let told = |net: u8| -> Vec<SocketAddr> {
			(0..4u16)
				.map(|n| format!("10.{}.0.{}:1", net, n).parse().unwrap())
				.collect()
		};
		let of = |net: u8| {
			let state = c.state.lock().unwrap();
			let heard = state.tried.keys().filter(|addr| match addr.ip() {
				std::net::IpAddr::V4(ip) => ip.octets()[1] == net,
				std::net::IpAddr::V6(_) => false,
			});
			heard.count()
		};
		c.handle(addr(1), peers_to(&c, addr(1), told(8)), NOW);
		assert_eq!((of(8), of(9)), (4, 0));
		c.handle(addr(2), peers_to(&c, addr(2), told(9)), NOW);
		assert_eq!((of(8), of(9)), (2, 2));
	}

	#[test]
	fn peers_heard_usable() {
		// What a peer tells of is tried only if a node can be at it; and
		// no more addresses at one host than may be peers there.
		let b = node(2);
		let told = |peers: &[&str]| -> Vec<String> {
			let a = node(1);
			let hello = a.hello(&addr(2), NOW);
			let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
			a.handle(addr(2), ack, NOW);
			let peers = peers.iter().map(|addr| addr.parse().unwrap()).collect();
			let outcome = a.handle(addr(2), peers_to(&a, addr(2), peers), NOW);
			let hellos = outcome.send.iter().filter(|(_, m)| m.name() == "HELLO");
			hellos.map(|(to, _)| to.to_string()).collect()
		};
		assert_eq!(
			told(&[
				// No port; no address; an address of many machines; and
				// addresses that are not IPv4 ones.
				"10.5.0.1:0",
				"0.0.0.0:3737",
				"224.0.0.1:3737",
				"255.255.255.255:3737",
				"[::]:3737",
				"[ff02::1]:3737",
				"[2001:db8::2]:3737",
				"10.5.0.2:3737",
			]),
			["10.5.0.2:3737"]
		);
		// Two ports at one address, which is as many as may be peers
		// there.
		assert_eq!(MAX_PER_HOST, 2);
		assert_eq!(
			told(&["10.5.0.1:1", "10.5.0.1:2", "10.5.0.1:3", "10.5.0.2:1"]),
			["10.5.0.1:1", "10.5.0.1:2", "10.5.0.2:1"]
		);
	}

	#[test]
	fn peers_heard_no_nearer_than_teller() {
		// A peer of the networks that all can reach tells of addresses
		// of this machine, of the networks about it, and of none that a
		// node is at: none of them is tried, nor kept to be. Only what
		// is no nearer than the peer that tells of it is: a peer of a
		// private network, or of this machine, tells of others of it.
		let tried = |teller: SocketAddr, peers: &[&str]| -> Vec<String> {
			let a = node(1).with_limits(Limits {
				per_host: 100,
				..Limits::default()
			});
			answer_at(&a, teller, NOW);
			let peers = peers.iter().map(|addr| addr.parse().unwrap()).collect();
			let outcome = a.handle(teller, peers_to(&a, teller, peers), NOW);
			let hellos = outcome.send.iter().filter(|(_, m)| m.name() == "HELLO");
			let state = a.state.lock().unwrap();
			for (to, _) in hellos {
				assert!(state.tried.contains_key(to), "{}", to);
			}
			let tried = state.tried.keys().filter(|addr| **addr != teller);
			let mut tried: Vec<String> = tried.map(|addr| addr.to_string()).collect();
			tried.sort();
			tried
		};
		let all = [
			"127.0.0.1:3737",
			"127.5.0.1:3737",
			"10.5.0.1:3737",
			"172.16.0.1:3737",
			"192.168.1.1:3737",
			"169.254.0.1:3737",
			"100.64.0.1:3737",
			"198.18.0.1:3737",
			"192.0.0.1:3737",
			"192.0.2.1:3737",
			"198.51.100.1:3737",
			"203.0.113.1:3737",
			"0.1.2.3:3737",
			"240.0.0.1:3737",
			"44.9.0.1:3737",
		];
		assert_eq!(tried(public(2, 1), &all), ["44.9.0.1:3737"]);
		let local = [
			"10.5.0.1:3737",
			"172.16.0.1:3737",
			"192.168.1.1:3737",
			"169.254.0.1:3737",
			"100.64.0.1:3737",
			"198.18.0.1:3737",
			"44.9.0.1:3737",
		];
		let mut expected = local.map(String::from).to_vec();
		expected.sort();
		assert_eq!(tried("10.9.0.1:3737".parse().unwrap(), &all), expected);
		expected.extend(["127.0.0.1:3737", "127.5.0.1:3737"].map(String::from));
		expected.sort();
		assert_eq!(tried("127.0.0.9:3737".parse().unwrap(), &all), expected);
	}

	#[test]
	fn peers_told_no_nearer_than_asker() {
		// A node that has peers of this machine, of a network about it,
		// and of elsewhere, tells a peer of elsewhere only of those of
		// elsewhere; and one of the network about it of all but those of
		// this machine.
		let a = node(1).with_limits(Limits {
			per_host: 100,
			..Limits::default()
		});
		let peers = ["127.0.0.1:5", "10.1.0.1:5", "44.1.0.1:5", "44.2.0.1:5"];
		for peer in peers {
			assert!(
				answer_at(&a, peer.parse().unwrap(), NOW)
					.confirmed
					.is_some()
			);
		}
		let told = |to: &str| {
			let mut told: Vec<String> = (a.sample(&to.parse().unwrap(), NOW).iter())
				.map(|addr| addr.to_string())
				.collect();
			told.sort();
			told
		};
		assert_eq!(told("44.2.0.1:5"), ["44.1.0.1:5"]);
		assert_eq!(told("10.1.0.1:5"), ["44.1.0.1:5", "44.2.0.1:5"]);
		assert_eq!(
			told("127.0.0.1:5"),
			["10.1.0.1:5", "44.1.0.1:5", "44.2.0.1:5"]
		);
	}

	#[test]
	fn peers_ping() {
		// A peer that has been quiet for a while is sent PING, and its
		// PONG shows that it is still there.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let second = 1000;
		for at in 1..PING_AFTER / second {
			let (sent, dropped) = tick(&nodes, 1, NOW + at * second);
			assert_eq!(sent, NONE);
			assert!(dropped.is_empty());
		}
		let now = NOW + PING_AFTER;
		assert_eq!(tick(&nodes, 1, now).0, ["PING to 2"]);
		// It answered, and was seen then.
		assert_eq!(a.peers()[0].1.last_seen, now);
		assert_eq!(tick(&nodes, 1, now + second).0, NONE);
		assert_eq!(tick(&nodes, 1, now + PING_AFTER).0, ["PING to 2"]);

		// The messages themselves: a PING is answered by a node that
		// has whoever sent it for a peer, with what it came with and a
		// cookie, and by no other, which says so by its silence; and a
		// PONG is taken only with the cookie that was sent, from the
		// address it was sent to, of a peer.
		let now = now + 3 * PING_AFTER;
		let ping = a.tick(now).send.remove(0).1;
		let Message::Ping { cookie, .. } = ping.clone() else {
			panic!("not a PING");
		};
		let stranger = node(9);
		assert_eq!(
			stranger.handle(addr(1), ping.clone(), now),
			Outcome::default()
		);
		let outcome = b.handle(addr(1), ping, now);
		assert_eq!(outcome.send.len(), 1);
		assert_eq!(outcome.send[0].0, addr(1));
		assert!(matches!(outcome.send[0].1, Message::Pong { echo, .. } if echo == cookie));
		let pong = Message::Pong {
			echo: cookie,
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(9), pong.clone(), now), Outcome::default());
		let bad = Message::Pong {
			echo: [0; 16],
			cookie: [0; 16],
		};
		assert_eq!(a.handle(addr(2), bad, now), Outcome::default());
		let outcome = a.handle(addr(2), pong.clone(), now);
		assert!(outcome.send.is_empty());
		let confirmed = outcome.confirmed.unwrap();
		assert_eq!((confirmed.addr, confirmed.new), (addr(2), false));
		assert_eq!(confirmed.peer.id, [2; 32]);
		// A PONG makes no peer of one that is not.
		let c = node(3);
		let Message::Ping { cookie, .. } = c.ping(&addr(2), None, now) else {
			panic!("not a PING");
		};
		let pong = Message::Pong {
			echo: cookie,
			cookie: [0; 16],
		};
		assert_eq!(c.handle(addr(2), pong, now), Outcome::default());
		assert!(c.is_empty());
	}

	#[test]
	fn peers_ping_proves() {
		// A PING with the cookie that the peer was last given shows the
		// peer to be there. One of a peer without it is answered, and
		// shows nothing.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let seen = |node: &Peers| node.peers()[0].1.last_seen;
		assert_eq!((seen(&a), seen(&b)), (NOW, NOW));

		// Each has a cookie of the other's from when they met, and so
		// the first PING of b shows a that b is there.
		let now = NOW + PING_AFTER;
		let ping = b.tick(now).send.remove(0).1;
		assert!(matches!(ping, Message::Ping { echo, .. } if echo != [0; 16]));
		let outcome = a.handle(addr(2), ping.clone(), now);
		let confirmed = outcome.confirmed.unwrap();
		assert_eq!((confirmed.addr, confirmed.new), (addr(2), false));
		assert_eq!(seen(&a), now);
		// And its answer shows b that a is.
		let pong = outcome.send[0].1.clone();
		assert_eq!(pong.name(), "PONG");
		assert!(b.handle(addr(1), pong, now).confirmed.is_some());
		assert_eq!(seen(&b), now);

		// From an address that is no peer's it is not answered; and
		// from the peer's it is answered, and shows nothing, when it is
		// too old, or has no cookie, or the wrong one.
		assert_eq!(a.handle(addr(9), ping.clone(), now), Outcome::default());
		let late = now + 2 * COOKIE_WINDOW;
		let outcome = a.handle(addr(2), ping.clone(), late);
		assert_eq!((outcome.send.len(), outcome.confirmed), (1, None));
		let Message::Ping { cookie, .. } = ping else {
			panic!("not a PING");
		};
		for echo in [[0; 16], [1; 16]] {
			let outcome = a.handle(addr(2), Message::Ping { cookie, echo }, now + 5);
			assert_eq!((outcome.send.len(), outcome.confirmed), (1, None));
		}
		assert_eq!(seen(&a), now);
		// A node that knows no cookie of the other's sends none.
		let c = node(3);
		let ping = c.ping(&addr(2), None, now);
		assert!(matches!(ping, Message::Ping { echo, .. } if echo == [0; 16]));
	}

	#[test]
	fn peers_ping_one_way() {
		// Of two peers that have nothing else to say to each other, one
		// sends the PINGs: the one whose turn comes first. The other
		// knows by them that it is there, and sends none.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
		// Each second b looks over its peers, and then a.
		for second in 1..=280u64 {
			let now = NOW + second * 1000;
			for message in tick(&nodes, 2, now).0 {
				from_b.push((second, message));
			}
			for message in tick(&nodes, 1, now).0 {
				from_a.push((second, message));
			}
		}
		let from_b: Vec<(u64, &str)> = from_b.iter().map(|(at, m)| (*at, m.as_str())).collect();
		// b has a cookie of a's from when a came to it.
		let pings: Vec<u64> = (1..=9).map(|n| 30 * n).collect();
		let expected: Vec<(u64, &str)> = pings.iter().map(|at| (*at, "PING to 1")).collect();
		assert_eq!(from_b, expected);
		assert_eq!(from_a, []);
		assert_eq!((a.len(), b.len()), (1, 1));
	}

	#[test]
	fn peers_again() {
		// A peer that has started again has this node for a peer no
		// longer, and answers no PING of it: the node makes itself known
		// to it again beside the next, is its peer, and has its answer
		// to the one after.
		let (a, b) = (node(1), node(2));
		carry(&[(1, &a), (2, &b)], 1, addr(2), a.hello(&addr(2), NOW));
		assert_eq!((a.len(), b.len()), (1, 1));
		let b = node(2);
		let nodes = [(1, &a), (2, &b)];
		let seen = |node: &Peers| node.peers()[0].1.last_seen;
		assert_eq!(tick(&nodes, 1, NOW + PING_AFTER).0, ["PING to 2"]);
		assert_eq!((seen(&a), b.len()), (NOW, 0));
		let now = NOW + PING_AFTER + PING_AGAIN;
		assert_eq!(tick(&nodes, 1, now).0, ["HELLO to 2", "PING to 2"]);
		// (Its answer to the HELLO does not show that it has this node
		// for a peer: its answer to a PING does.)
		assert_eq!((seen(&a), b.len()), (NOW, 1));
		let now = now + PING_AGAIN;
		assert_eq!(tick(&nodes, 1, now).0, ["HELLO to 2", "PING to 2"]);
		assert_eq!((seen(&a), a.len()), (now, 1));
		for second in 1..PING_AFTER / 1000 {
			assert_eq!(
				tick(&nodes, 1, now + second * 1000),
				(Vec::new(), Vec::new())
			);
		}

		// One that has no room for the node answers its HELLO each
		// time, and no PING: and is a peer no more, as one that is gone.
		// (It is then tried as any address that was of a peer is, and
		// taken for one again while it answers that.)
		let (a, b) = (node(1), node(2));
		carry(&[(1, &a), (2, &b)], 1, addr(2), a.hello(&addr(2), NOW));
		let b = node(2).with_limits(Limits {
			live: 0,
			..Limits::default()
		});
		let nodes = [(1, &a), (2, &b)];
		let mut dropped_at = None;
		for second in 1..=90u64 {
			let (_, dropped) = tick(&nodes, 1, NOW + second * 1000);
			if !dropped.is_empty() {
				assert_eq!(dropped_at.replace(second), None);
			}
		}
		assert_eq!((dropped_at, a.len(), b.len()), (Some(90), 0, 0));
	}

	#[test]
	fn peers_dropped() {
		// A peer that answers no PING is sent three, and then is a peer
		// no more: with a HELLO beside each after the first, as it may
		// be there and have this node for a peer no longer. It is tried
		// again as an address that was of a peer.
		let (a, b) = (node(1), node(2));
		carry(&[(1, &a), (2, &b)], 1, addr(2), a.hello(&addr(2), NOW));
		// b is gone: nothing that a sends is answered.
		let alone = [(1, &a)];
		let mut sent = Vec::new();
		let mut dropped_at = None;
		for second in 1..=200u64 {
			let (messages, dropped) = tick(&alone, 1, NOW + second * 1000);
			for message in messages {
				sent.push((second, message));
			}
			if !dropped.is_empty() {
				assert_eq!(dropped, [addr(2)]);
				assert_eq!(dropped_at.replace(second), None);
			}
		}
		assert_eq!(PING_AFTER + 3 * PING_AGAIN, 90_000);
		assert_eq!(dropped_at, Some(90));
		let sent: Vec<(u64, &str)> = sent.iter().map(|(at, m)| (*at, m.as_str())).collect();
		assert_eq!(
			sent,
			[
				(30, "PING to 2"),
				(50, "HELLO to 2"),
				(50, "PING to 2"),
				(70, "HELLO to 2"),
				(70, "PING to 2"),
				(92, "HELLO to 2"),
				(96, "HELLO to 2"),
				(104, "HELLO to 2"),
				(120, "HELLO to 2"),
				(152, "HELLO to 2"),
			]
		);
		// It is known of still, and is not a peer.
		assert_eq!((a.known_len(), a.len()), (1, 0));

		// When it is back, it is a peer again, and a new one.
		let both = [(1, &a), (2, &b)];
		let now = NOW + 216 * 1000;
		let hello = a.tick(now).send.remove(0).1;
		let ack = b.handle(addr(1), hello, now).send.remove(0).1;
		let outcome = a.handle(addr(2), ack, now);
		assert!(outcome.confirmed.unwrap().new);
		assert!(outcome.save);
		assert_eq!((a.known_len(), a.len()), (1, 1));
		// (What a sends it in answer is carried: and b, having a for a
		// peer, answers the PING that asks so.)
		for (to, message) in outcome.send {
			carry_at(&both, 1, to, message, now);
		}
		assert_eq!(tick(&both, 1, now + 1000).0, NONE);
	}

	#[test]
	fn peers_asked_again() {
		// Every so often a peer is asked again for the peers it knows,
		// which is to begin again with it.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		// b, which a came to, has no need to ask a: it was told of the
		// peers of a as a was of its own.
		assert_eq!(tick(&nodes, 2, NOW + 1000).0, NONE);
		assert_eq!(tick(&nodes, 2, NOW + 2000).0, NONE);

		// A third node that b comes to know is learnt of by a when a
		// asks again.
		let c = node(3);
		let all = [(1, &a), (2, &b), (3, &c)];
		carry(&[(2, &b), (3, &c)], 3, addr(2), c.hello(&addr(2), NOW));
		assert_eq!((a.len(), b.len(), c.len()), (1, 2, 1));
		let mut asked = Vec::new();
		for second in 1..=ASK_EVERY / 1000 {
			let (sent, _) = tick(&all, 1, NOW + second * 1000);
			if sent.contains(&String::from("HELLO to 2")) {
				asked.push(second);
			}
		}
		assert_eq!(asked, [ASK_EVERY / 1000]);
		assert_eq!((a.len(), b.len(), c.len()), (2, 2, 2));
	}

	#[test]
	fn peers_asked_one_way() {
		// When one of two peers asks the other again, each is told of
		// the peers of the other, and the other has no need to ask: so
		// it is the one whose turn comes first that asks, each time.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let (mut from_a, mut from_b) = (Vec::new(), Vec::new());
		// Each second b looks over its peers, and then a.
		for second in 1..=2 * ASK_EVERY / 1000 + 10 {
			let now = NOW + second * 1000;
			for message in tick(&nodes, 2, now).0 {
				from_b.push((second, message));
			}
			for message in tick(&nodes, 1, now).0 {
				from_a.push((second, message));
			}
		}
		let hellos: Vec<u64> = from_b
			.iter()
			.filter(|(_, message)| message == "HELLO to 1")
			.map(|(at, _)| *at)
			.collect();
		assert_eq!(hellos, [300, 600]);
		assert_eq!(from_a, []);
		assert_eq!((a.len(), b.len()), (1, 1));
	}

	#[test]
	fn peers_room() {
		// With room for two peers at once, a third is not taken until
		// one of them is gone.
		let a = node(1).with_limits(Limits {
			live: 2,
			stored: 3,
			..Limits::default()
		});
		// The node numbered `n` answers a HELLO of a, at the time `now`.
		let answer = |n: u16, now: u64| answer_at(&a, addr(n), now);
		assert!(answer(2, NOW).save);
		assert!(answer(3, NOW + 1).save);
		assert_eq!(answer(4, NOW + 2), Outcome::default());
		assert_eq!(a.len(), 2);

		// 2 goes quiet, and is a peer no more: there is room for 4, in
		// the table and in the store, which has 2 and 3.
		let mut dropped = Vec::new();
		for second in 1..=100u64 {
			let now = NOW + second * 1000;
			dropped.extend(a.tick(now).dropped);
			if second % 20 == 0 {
				answer(3, now);
			}
		}
		assert_eq!(dropped.len(), 1);
		assert_eq!(dropped[0].0, addr(2));
		let later = NOW + 101_000;
		let outcome = answer(4, later);
		assert!(outcome.confirmed.unwrap().new);
		assert!(outcome.save);
		assert_eq!(outcome.forget, None);
		assert_eq!((a.len(), a.known_len()), (2, 3));

		// 3 goes quiet too, and 5 comes: the store has room for three,
		// and has 2, 3 and 4. The one of those that do not answer that
		// it is longest since it was seen makes room, which is 2.
		let mut dropped = Vec::new();
		for second in 102..=200u64 {
			let now = NOW + second * 1000;
			dropped.extend(a.tick(now).dropped);
			if second % 20 == 0 {
				answer(4, now);
			}
		}
		assert_eq!(dropped.len(), 1);
		assert_eq!(dropped[0].0, addr(3));
		let outcome = answer(5, NOW + 201_000);
		assert!(outcome.save);
		assert_eq!(outcome.forget, Some(addr(2)));
		// 2 is known of no more; 3 is, and 4 and 5 are peers.
		assert_eq!((a.len(), a.known_len()), (2, 3));
		let tried: Vec<SocketAddr> = (0..2000u64)
			.flat_map(|second| a.tick(NOW + 202_000 + second * 1000).send)
			.filter(|(_, message)| message.name() == "HELLO")
			.map(|(to, _)| to)
			.collect();
		assert!(tried.contains(&addr(3)));
		assert!(!tried.contains(&addr(2)));

		// When all that the store has room for answer, one more is a
		// peer, and is not put in the store.
		let a = node(1).with_limits(Limits {
			live: 5,
			stored: 2,
			..Limits::default()
		});
		let answer = |n: u16, now: u64| answer_at(&a, addr(n), now);
		assert!(answer(2, NOW).save);
		assert!(answer(3, NOW).save);
		let outcome = answer(4, NOW);
		assert!(outcome.confirmed.unwrap().new);
		assert!(!outcome.save);
		assert_eq!(outcome.forget, None);
		assert_eq!(a.len(), 3);
		// Those that are there go on being put there, now and then.
		assert!(answer(2, NOW + SAVE_EVERY).save);
		assert!(!answer(4, NOW + SAVE_EVERY).save);

		// When the one that is not there goes quiet, it is not known of
		// as those in the store are: it is tried for a while, and then
		// no more. If it comes back, it is not put there still.
		let mut dropped = Vec::new();
		let mut tried = Vec::new();
		for second in 61..=2000u64 {
			let now = NOW + second * 1000;
			let tick = a.tick(now);
			dropped.extend(tick.dropped);
			if tick
				.send
				.iter()
				.any(|(to, m)| *to == addr(4) && m.name() == "HELLO")
			{
				tried.push(second);
			}
			// (With the cookie that each was given: which shows that
			// it has this node for a peer, as its answer to a HELLO
			// does not.)
			if second % 20 == 0 {
				comes(&a, addr(2), now);
				comes(&a, addr(3), now);
			}
			if second == 200 {
				assert_eq!((a.len(), a.known_len()), (2, 2));
			}
		}
		assert_eq!(dropped.len(), 1);
		assert_eq!(dropped[0].0, addr(4));
		// (Twice beside a PING, before it was a peer no more.)
		assert_eq!(tried.len(), 2 + 8);
		assert!(*tried.last().unwrap() < 1000);
		let outcome = answer(4, NOW + 2_001_000);
		assert!(outcome.confirmed.unwrap().new);
		assert!(!outcome.save);
		assert_eq!(outcome.forget, None);
	}

	#[test]
	fn peers_per_host() {
		// No more peers than is set are at one address, whatever their
		// ports; those at other addresses are peers as ever.
		let a = node(1).with_limits(Limits {
			per_host: 4,
			..Limits::default()
		});
		let answer = |from: &str, now: u64| answer_at(&a, from.parse().unwrap(), now);
		for port in 1..=4 {
			assert!(
				answer(&format!("10.7.7.7:{}", port), NOW)
					.confirmed
					.is_some()
			);
		}
		assert_eq!(answer("10.7.7.7:5", NOW), Outcome::default());
		assert_eq!(answer("10.7.7.7:6", NOW), Outcome::default());
		assert!(answer("10.7.7.8:5", NOW).confirmed.is_some());
		assert_eq!(a.len(), 5);
		// One that is a peer already is one still.
		assert!(answer("10.7.7.7:4", NOW + 1).confirmed.is_some());

		// One that asks for the peers is told of them: and is made one,
		// as those that come are counted apart from those that the node
		// sought. (And let go again, so that what follows is of those
		// that it sought.)
		let from: SocketAddr = "10.7.7.7:9".parse().unwrap();
		let outcome = comes(&a, from, NOW);
		assert!(outcome.confirmed.is_some());
		assert_eq!(outcome.send[0].1.name(), "PEERS");
		assert_eq!(a.len(), 6);
		a.state.lock().unwrap().part(&from, NOW);
		assert_eq!(a.len(), 5);

		// When one of the four has gone quiet, there is room for another
		// at that address.
		let mut dropped = Vec::new();
		for second in 1..=100u64 {
			let now = NOW + second * 1000;
			dropped.extend(a.tick(now).dropped);
			if second % 20 == 0 {
				for from in ["10.7.7.7:2", "10.7.7.7:3", "10.7.7.7:4"] {
					answer(from, now);
				}
			}
		}
		assert_eq!(dropped.len(), 2);
		assert!(
			dropped
				.iter()
				.any(|(addr, _)| addr.to_string() == "10.7.7.7:1")
		);
		// And in the store: which has no more of one address than may be
		// peers there, so that the one that went quiet is forgotten for
		// the one that comes, and no other address's is.
		let outcome = answer("10.7.7.7:5", NOW + 101_000);
		assert!(outcome.confirmed.is_some() && outcome.save);
		assert_eq!(outcome.forget, Some("10.7.7.7:1".parse().unwrap()));
		assert_eq!(answer("10.7.7.7:6", NOW + 101_000), Outcome::default());

		// Unless another number is set, it is two.
		assert_eq!(MAX_PER_HOST, 2);
		let a = node(1);
		let answer = |from: &str| answer_at(&a, from.parse().unwrap(), NOW);
		assert!(answer("10.7.7.7:1").confirmed.is_some());
		assert!(answer("10.7.7.7:2").confirmed.is_some());
		assert_eq!(answer("10.7.7.7:3"), Outcome::default());
	}

	#[test]
	fn peers_outbound() {
		// A node that seeks two peers, and has room for five in all.
		let a = node(1).with_limits(Limits {
			live: 5,
			outbound: 2,
			..Limits::default()
		});
		// It knows of six addresses. No more are tried at once than it
		// has yet to find.
		let known: Vec<(SocketAddr, u64, bool)> = (2..8).map(|n| (addr(n), NOW, true)).collect();
		a.know(&known);
		let hellos = |tick: &Tick| -> Vec<SocketAddr> {
			let hellos = tick.send.iter().filter(|(_, m)| m.name() == "HELLO");
			hellos.map(|(to, _)| *to).collect()
		};
		let first = hellos(&a.tick(NOW));
		assert_eq!(first.len(), 2);
		// They do not answer. The next tick tries two more.
		let next = hellos(&a.tick(NOW + 1000));
		assert_eq!(next.len(), 2);
		assert!(next.iter().all(|addr| !first.contains(addr)));

		// Two answer, and the node seeks no more: the rest wait, for as
		// long as the two go on answering.
		let (one, two) = (first[0], next[0]);
		assert!(answer_at(&a, one, NOW + 1500).confirmed.is_some());
		assert!(answer_at(&a, two, NOW + 1500).confirmed.is_some());
		assert_eq!(a.len(), 2);
		for second in 2..400u64 {
			let now = NOW + second * 1000;
			// Nothing is tried but the two, which are asked again for
			// their peers now and then.
			let tried = hellos(&a.tick(now));
			assert!(tried.iter().all(|addr| *addr == one || *addr == two));
			if second % 20 == 0 {
				answer_at(&a, one, now);
				answer_at(&a, two, now);
			}
		}
		// One more that answers late is not taken.
		let now = NOW + 400_000;
		assert_eq!(answer_at(&a, first[1], now), Outcome::default());
		assert_eq!(a.len(), 2);

		// Nodes that come to it are taken, as many as there is room for
		// beside the two: three, and not a fourth.
		for n in 20..23 {
			assert!(comes(&a, addr(n), now).confirmed.is_some());
		}
		let outcome = comes(&a, addr(23), now);
		assert_eq!(outcome.confirmed, None);
		assert_eq!(outcome.send[0].1.name(), "PEERS");
		assert_eq!(a.len(), 5);

		// When one of the two it sought goes quiet, it seeks again.
		let mut sought = Vec::new();
		for second in 401..520u64 {
			let now = NOW + second * 1000;
			let tick = a.tick(now);
			sought.extend(hellos(&tick).into_iter().filter(|addr| *addr != two));
			if second % 20 == 0 {
				answer_at(&a, two, now);
			}
		}
		assert!(!sought.is_empty());

		// The room for those that come is not taken by those it seeks,
		// nor theirs by those that come: with room for five and two
		// sought, three may come though none has been found yet.
		let b = node(2).with_limits(Limits {
			live: 5,
			outbound: 2,
			..Limits::default()
		});
		for n in 20..24 {
			assert_eq!(comes(&b, addr(n), NOW).confirmed.is_some(), n < 23);
		}
		assert!(answer_at(&b, addr(30), NOW).confirmed.is_some());
		assert!(answer_at(&b, addr(31), NOW).confirmed.is_some());
		assert_eq!(answer_at(&b, addr(32), NOW), Outcome::default());
		assert_eq!(b.len(), 5);
	}

	#[test]
	fn peers_outbound_seeds() {
		// The addresses that a node is told of when it starts are tried
		// whether it seeks peers or not, and are peers when they answer,
		// however many it has sought.
		let a = node(1).with_limits(Limits {
			outbound: 1,
			..Limits::default()
		});
		a.know(&[(addr(2), NOW, true)]);
		a.seed(&[addr(3), addr(4)]);
		let mut to: Vec<SocketAddr> = a.tick(NOW).send.iter().map(|(to, _)| *to).collect();
		to.sort();
		assert_eq!(to, [addr(2), addr(3), addr(4)]);
		assert!(answer_at(&a, addr(2), NOW).confirmed.is_some());
		assert!(answer_at(&a, addr(3), NOW).confirmed.is_some());
		assert_eq!(a.len(), 2);
		// The other is tried still, and one that is only known of is not.
		a.know(&[(addr(5), NOW, true)]);
		let to: Vec<SocketAddr> = a.tick(NOW + 2000).send.iter().map(|(to, _)| *to).collect();
		assert_eq!(to, [addr(4)]);
		assert!(answer_at(&a, addr(4), NOW + 2000).confirmed.is_some());
		assert_eq!(a.len(), 3);

		// One that the node was told of is one still when it has been a
		// peer and has gone quiet: it is tried though the node seeks no
		// peers, and is a peer again though it has as many as it seeks.
		let a = node(1).with_limits(Limits {
			outbound: 0,
			..Limits::default()
		});
		a.seed(&[addr(2)]);
		assert_eq!(a.tick(NOW).send.len(), 1);
		assert!(answer_at(&a, addr(2), NOW).confirmed.is_some());
		let mut dropped = Vec::new();
		let mut tried = 0;
		for second in 1..=200u64 {
			let tick = a.tick(NOW + second * 1000);
			dropped.extend(tick.dropped);
			tried += tick
				.send
				.iter()
				.filter(|(_, m)| m.name() == "HELLO")
				.count();
		}
		assert_eq!((dropped.len(), a.len()), (1, 0));
		assert!(tried > 3, "{}", tried);
		assert!(answer_at(&a, addr(2), NOW + 201_000).confirmed.is_some());

		// What a peer tells of is kept, and is not tried until the node
		// seeks peers.
		let (a, b) = (
			node(1).with_limits(Limits {
				outbound: 1,
				..Limits::default()
			}),
			node(2),
		);
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		let hello = a.hello(&addr(2), NOW);
		let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
		a.handle(addr(2), ack, NOW);
		let peers = peers_to(&a, addr(2), vec![addr(7), addr(8)]);
		let outcome = a.handle(addr(2), peers, NOW);
		assert_eq!(outcome.send, [(addr(2), peers_to(&b, addr(1), vec![]))]);
		assert_eq!(tick(&nodes, 1, NOW + 1000).0, NONE);
		// b goes: they are tried, one at a time.
		let alone = [(1, &a)];
		let mut sought = Vec::new();
		for second in 2..100u64 {
			sought.extend(tick(&alone, 1, NOW + second * 1000).0);
		}
		sought.retain(|message| message.starts_with("HELLO"));
		sought.dedup();
		assert!(
			sought.contains(&String::from("HELLO to 7"))
				|| sought.contains(&String::from("HELLO to 8"))
		);
	}

	/// An address that all can reach, in the network numbered `net`.
	fn public(net: u8, last: u8) -> SocketAddr {
		format!("44.{}.0.{}:3737", net, last).parse().unwrap()
	}

	#[test]
	fn peers_network() {
		// Of the peers that a node seeks, one is in a network; and no
		// more than is set are in one in all.
		let a = node(1).with_limits(Limits {
			outbound: 8,
			per_network: 3,
			..Limits::default()
		});
		assert!(answer_at(&a, public(1, 1), NOW).confirmed.is_some());
		assert_eq!(answer_at(&a, public(1, 2), NOW), Outcome::default());
		assert!(answer_at(&a, public(2, 1), NOW).confirmed.is_some());
		// Those that come, which are counted apart from those it sought:
		// three in the first network, and not a fourth (none of them
		// having held its place for long enough to give it way).
		assert!(comes(&a, public(1, 3), NOW).confirmed.is_some());
		assert!(comes(&a, public(1, 4), NOW).confirmed.is_some());
		assert!(comes(&a, public(1, 5), NOW).confirmed.is_some());
		assert_eq!(comes(&a, public(1, 6), NOW).confirmed, None);
		assert!(comes(&a, public(3, 5), NOW).confirmed.is_some());
		assert_eq!(a.len(), 6);
		// One that the node was told of when it started is a peer
		// whatever network it is in.
		a.seed(&[public(1, 9)]);
		assert!(answer_at(&a, public(1, 9), NOW).confirmed.is_some());

		// Nor is an address tried in a network that the node has sought
		// a peer in; and of two in another network, one is tried at a
		// time.
		a.know(&[
			(public(1, 7), NOW, true),
			(public(4, 1), NOW, true),
			(public(4, 2), NOW, true),
		]);
		let hellos = |tick: Tick| -> Vec<SocketAddr> {
			let hellos = tick.send.into_iter().filter(|(_, m)| m.name() == "HELLO");
			hellos.map(|(to, _)| to).collect()
		};
		let first = hellos(a.tick(NOW));
		assert_eq!(first.len(), 1);
		assert!(first[0] == public(4, 1) || first[0] == public(4, 2));
		assert_eq!(hellos(a.tick(NOW + 1000)), []);
		assert_eq!(hellos(a.tick(NOW + RETRY_FIRST)).len(), 1);

		// What a peer tells of is not tried at once in such a network.
		answer_at(&a, public(2, 1), NOW);
		let told = vec![public(1, 50), public(2, 50), public(5, 1)];
		let outcome = a.handle(public(2, 1), peers_to(&a, public(2, 1), told), NOW);
		let hellos: Vec<SocketAddr> = outcome
			.send
			.iter()
			.filter(|(_, m)| m.name() == "HELLO")
			.map(|(to, _)| *to)
			.collect();
		assert_eq!(hellos, [public(5, 1)]);

		// The networks that not all can reach, of this machine and of
		// those about it, are not counted: their addresses are not to be
		// had by whoever would have them.
		let a = node(1).with_limits(Limits {
			per_host: 100,
			..Limits::default()
		});
		for from in ["127.0.0.1", "10.3.0.1", "192.168.0.1", "172.16.0.1"] {
			for port in 1..=20 {
				let from = format!("{}:{}", from, port).parse().unwrap();
				assert!(answer_at(&a, from, NOW).confirmed.is_some());
			}
		}
		assert_eq!(a.len(), 80);
	}

	#[test]
	fn peers_anchors() {
		// The anchors are the two peers that the node sought that it has
		// had longest. They are told of when they are others than they
		// were, to be put in the store.
		let a = node(1);
		assert_eq!(a.tick(NOW).anchors, None);
		// One that came is no anchor, nor is one the node was told of.
		assert!(comes(&a, addr(9), NOW).confirmed.is_some());
		a.seed(&[addr(8)]);
		assert!(answer_at(&a, addr(8), NOW).confirmed.is_some());
		assert_eq!(a.tick(NOW + 1).anchors, None);
		assert!(answer_at(&a, addr(3), NOW + 10).confirmed.is_some());
		assert_eq!(a.tick(NOW + 11).anchors, Some(vec![addr(3)]));
		assert!(answer_at(&a, addr(2), NOW + 20).confirmed.is_some());
		assert!(answer_at(&a, addr(4), NOW + 30).confirmed.is_some());
		assert_eq!(a.tick(NOW + 31).anchors, Some(vec![addr(3), addr(2)]));
		assert_eq!(a.tick(NOW + 32).anchors, None);

		// When the first of them goes quiet, the next takes its place.
		let mut told = Vec::new();
		for second in 1..=100u64 {
			let now = NOW + second * 1000;
			told.extend(a.tick(now).anchors);
			if second % 20 == 0 {
				answer_at(&a, addr(2), now);
				answer_at(&a, addr(4), now);
			}
		}
		assert_eq!(told, [vec![addr(2), addr(4)]]);
		// And when all have, those that there were are left as they are.
		let mut told = Vec::new();
		for second in 101..=300u64 {
			told.extend(a.tick(NOW + second * 1000).anchors);
		}
		assert_eq!(told, Vec::<Vec<SocketAddr>>::new());
		assert_eq!(a.len(), 0);

		// When the node starts, the anchors that the store has are tried
		// before the other addresses that it has found a node at.
		let a = node(1).with_limits(Limits {
			outbound: 2,
			..Limits::default()
		});
		let known: Vec<(SocketAddr, u64, bool)> = (2..40).map(|n| (addr(n), NOW, true)).collect();
		a.know(&known);
		a.anchor(&[addr(17), addr(50)]);
		// They are not told of again as they are.
		let tick = a.tick(NOW);
		assert_eq!(tick.anchors, None);
		let mut to: Vec<SocketAddr> = tick.send.iter().map(|(to, _)| *to).collect();
		to.sort();
		assert_eq!(to, [addr(17), addr(50)]);
		// One of them that the store does not have as a peer is tried
		// for as long as the node has no peer, as seldom as anything is
		// after a while: and once it has one, for a while, and then no
		// more.
		assert_eq!(a.known_len(), 38);
		let mut tried = 0;
		for second in 1..=2000u64 {
			let tick = a.tick(NOW + second * 1000);
			tried += tick.send.iter().filter(|(to, _)| *to == addr(50)).count();
		}
		assert_eq!(tried, 12);
		let c = node(9);
		let later = NOW + 2001 * 1000;
		carry_at(
			&[(1, &a), (9, &c)],
			9,
			addr(1),
			c.hello(&addr(1), later),
			later,
		);
		assert_eq!(a.len(), 1);
		let mut tried = 0;
		for second in 2001..=4000u64 {
			let tick = tick_with(&a, &c, NOW + second * 1000);
			tried += tick.send.iter().filter(|(to, _)| *to == addr(50)).count();
		}
		assert_eq!(a.len(), 1);
		assert!(tried <= 1, "{}", tried);
	}

	#[test]
	fn peers_make_room() {
		// With room for four that come, and four that have: three of
		// them in one network.
		let a = node(1).with_limits(Limits {
			live: 6,
			outbound: 2,
			..Limits::default()
		});
		for (n, from) in [public(1, 1), public(1, 2), public(1, 3), public(2, 1)]
			.into_iter()
			.enumerate()
		{
			let outcome = comes(&a, from, NOW + n as u64);
			assert!(outcome.confirmed.is_some());
			assert_eq!(outcome.dropped, None);
		}
		// One that comes from another network is taken, and the last to
		// come of the three makes room for it.
		let outcome = comes(&a, public(3, 1), NOW + 10);
		assert!(outcome.confirmed.unwrap().new);
		let (addr, peer) = outcome.dropped.unwrap();
		assert_eq!((addr, peer.id), (public(1, 3), id_of(public(1, 3))));
		assert_eq!(a.len(), 4);
		// It may come back, and is known of.
		assert_eq!(a.known_len(), 5);
		// And so again, of the two.
		let outcome = comes(&a, public(4, 1), NOW + 11);
		assert_eq!(outcome.dropped.unwrap().0, public(1, 2));
		// Now no network has more of them than another: one more that
		// comes is not taken, whatever network it is from.
		for from in [public(5, 1), public(1, 9), public(4, 2)] {
			let outcome = comes(&a, from, NOW + 12);
			assert_eq!((outcome.confirmed, outcome.dropped), (None, None));
		}
		// Nor does one make room that would leave its own network as
		// crowded as the other was.
		let b = node(2).with_limits(Limits {
			live: 4,
			outbound: 1,
			..Limits::default()
		});
		for from in [public(1, 1), public(1, 2), public(2, 1)] {
			assert!(comes(&b, from, NOW).confirmed.is_some());
		}
		let outcome = comes(&b, public(2, 2), NOW + 1);
		assert_eq!((outcome.confirmed, outcome.dropped), (None, None));
		// The peers that the node sought make room for none.
		assert!(answer_at(&b, public(7, 1), NOW).confirmed.is_some());
		assert_eq!(answer_at(&b, public(8, 1), NOW + 2), Outcome::default());
		assert_eq!(b.len(), 4);
	}

	#[test]
	fn peers_network_filled_by_one_party_keeps_no_node_out() {
		// One party has four hosts in the network of an honest node, and
		// comes to another node from two ports of each: as many as that
		// node takes of one network, unless another number is set.
		let (v, h) = (node(1), node(2));
		let (at_v, at_h) = (public(9, 1), public(7, 200));
		let theirs: Vec<SocketAddr> = (1..=4u8)
			.flat_map(|host| [3737, 3738].map(|port| SocketAddr::new(public(7, host).ip(), port)))
			.collect();
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}
		assert_eq!(v.len(), 8);

		// The honest node starts, and seeks the other, which it found
		// before. For twenty minutes each looks over its peers every
		// second, and what they send each other is carried; the eight go
		// on showing that they are there, as costs them nothing.
		h.know(&[(at_v, NOW, true)]);
		let (mut heard, mut held) = (0, 0);
		let seconds = 1200u64;
		for second in 0..seconds {
			let now = NOW + second * 1000;
			if second % 20 == 0 {
				for from in &theirs {
					comes(&v, *from, now);
				}
			}
			let from_h = h.tick(now).send.into_iter().map(|(to, m)| (at_h, to, m));
			let from_v = v.tick(now).send.into_iter().map(|(to, m)| (at_v, to, m));
			let mut queue: VecDeque<(SocketAddr, SocketAddr, Message)> =
				from_h.chain(from_v).collect();
			while let Some((from, to, message)) = queue.pop_front() {
				let node = match to {
					to if to == at_v => &v,
					to if to == at_h => &h,
					// (What is sent to the eight is lost.)
					_ => continue,
				};
				for (next, message) in node.handle(from, message, now).send {
					queue.push_back((to, next, message));
				}
			}
			// Whether the other node hears the honest one now: takes a
			// message of the chain from it. And whether the honest one
			// has the other for a peer.
			heard += u64::from(v.hears(&at_h, &cookie_at(&v, at_h, now), now));
			held += u64::from(h.peers().iter().any(|(addr, _)| *addr == at_v));
		}
		// The honest node is heard at some time: it is not for whoever
		// came first from its network to keep it from every node there
		// is, at the cost of four addresses in the one network, and to be
		// all the peers it has.
		assert!(
			heard > 0,
			"in {} seconds the node was never heard, and held the one that would not hear it \
			 for a peer in {} of them",
			seconds,
			held
		);
	}

	/// Has the nodes `v` and `h`, at `at_v` and `at_h`, look over their
	/// peers every second for `seconds` of them, and carries what they
	/// send each other: what is sent elsewhere is lost. Every `every`
	/// seconds each of `theirs` shows `v` that it is there, as one that
	/// comes does: and so comes anew, if it is a peer no more. Returns in
	/// how many of the seconds `v` heard `h`, which is to say would take
	/// a message of the chain from it; and in how many `h` had `v` for a
	/// peer and was not heard by it.
	fn beside(
		(v, at_v): (&Peers, SocketAddr),
		(h, at_h): (&Peers, SocketAddr),
		theirs: &[SocketAddr],
		every: u64,
		seconds: u64,
	) -> (u64, u64) {
		let (mut heard, mut unheard) = (0, 0);
		for second in 0..seconds {
			let now = NOW + second * 1000;
			if second % every == 0 {
				for from in theirs {
					comes(v, *from, now);
				}
			}
			let from_h = h.tick(now).send.into_iter().map(|(to, m)| (at_h, to, m));
			let from_v = v.tick(now).send.into_iter().map(|(to, m)| (at_v, to, m));
			let mut queue: VecDeque<(SocketAddr, SocketAddr, Message)> =
				from_h.chain(from_v).collect();
			while let Some((from, to, message)) = queue.pop_front() {
				let node = match to {
					to if to == at_v => v,
					to if to == at_h => h,
					_ => continue,
				};
				for (next, message) in node.handle(from, message, now).send {
					queue.push_back((to, next, message));
				}
			}
			let hears = v.hears(&at_h, &cookie_at(v, at_h, now), now);
			let holds = h.peers().iter().any(|(addr, _)| *addr == at_v);
			heard += u64::from(hears);
			unheard += u64::from(holds && !hears);
		}
		(heard, unheard)
	}

	#[test]
	fn peers_host_filled_by_one_party_keeps_no_node_out() {
		// An honest node is at an address that it shares with others, as
		// those behind one translation of addresses do. One of them comes
		// to another node from two ports of that address: as many as that
		// node takes of one address, unless another number is set. It
		// costs the one that does so no address at all.
		assert_eq!(Limits::default().per_host, 2);
		let (v, h) = (node(1), node(2));
		let (at_v, shared) = (public(9, 1), public(7, 200).ip());
		let at_h = SocketAddr::new(shared, 3739);
		let theirs = [3737, 3738].map(|port| SocketAddr::new(shared, port));
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}

		// The honest node starts, and seeks the other, which it found
		// before: for twenty minutes, as the two go on showing that they
		// are there.
		h.know(&[(at_v, NOW, true)]);
		let seconds = 1200;
		let (heard, unheard) = beside((&v, at_v), (&h, at_h), &theirs, 20, seconds);
		// It is heard at some time: the room of an address is not for
		// ever theirs that came first from it.
		assert!(
			heard > 0,
			"in {} seconds the node was never heard, and held the one that would not hear it \
			 for a peer in {} of them",
			seconds,
			unheard
		);
	}

	#[test]
	fn peers_network_filled_by_those_that_came_keeps_out_none_that_the_node_seeks() {
		// One party comes to a node from eight addresses of one network:
		// as many as the node takes of it. In that network is an honest
		// node that this one found before, by seeking it, and that has
		// been away a while: it knows nothing of this one now, and does
		// not come to it. It only answers.
		let (v, h) = (node(1), node(2));
		let (at_v, at_h) = (public(9, 1), public(7, 200));
		let theirs: Vec<SocketAddr> = (1..=4u8)
			.flat_map(|host| [3737, 3738].map(|port| SocketAddr::new(public(7, host).ip(), port)))
			.collect();
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}
		v.know(&[(at_h, NOW, true)]);

		// For twenty minutes the node seeks it, and it answers each time.
		let seconds = 1200;
		let (heard, _) = beside((&v, at_v), (&h, at_h), &theirs, 20, seconds);
		// The node has it for a peer at some time. Those that came are
		// not to say which of a network the node may seek: else four
		// addresses in each network that honest nodes are in leave it
		// none to seek but theirs, and none to come but theirs.
		assert!(
			heard > 0,
			"in {} seconds the node never had for a peer the one it sought and found there",
			seconds
		);
	}

	#[test]
	fn peers_network_filled_by_one_party_that_comes_back_keeps_no_node_out() {
		// As in the test before the last: four hosts of one party in the
		// network of an honest node, two ports of each. But each of the
		// eight shows itself every second, which costs nothing: so one
		// that is made to give its place comes for it again in the same
		// second, while the honest node, if it is put out, is not told
		// and does not come again for most of a minute.
		let (v, h) = (node(1), node(2));
		let (at_v, at_h) = (public(9, 1), public(7, 200));
		let theirs: Vec<SocketAddr> = (1..=4u8)
			.flat_map(|host| [3737, 3738].map(|port| SocketAddr::new(public(7, host).ip(), port)))
			.collect();
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}
		h.know(&[(at_v, NOW, true)]);
		let seconds = 1200;
		let (heard, unheard) = beside((&v, at_v), (&h, at_h), &theirs, 1, seconds);
		// The honest node is heard the greater part of the time. To be
		// let in for a moment, each time it comes, and put out by the one
		// it took the place of, is to be kept out.
		assert!(
			2 * heard >= seconds,
			"the node was heard in {} of {} seconds, and held the one that did not hear it for \
			 a peer in {} of them",
			heard,
			seconds,
			unheard
		);
	}

	#[test]
	fn peers_network_filled_from_eight_hosts_keeps_no_node_out() {
		// One party has eight hosts in the network of an honest node, and
		// comes to another node from one port of each: so no host of it
		// has more places there than the honest node would. It is twice
		// the addresses of the test before the last, and still of the one
		// network.
		let (v, h) = (node(1), node(2));
		let (at_v, at_h) = (public(9, 1), public(7, 200));
		let theirs: Vec<SocketAddr> = (1..=8u8).map(|host| public(7, host)).collect();
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}
		assert_eq!(v.len(), Limits::default().per_network);
		h.know(&[(at_v, NOW, true)]);
		let seconds = 1200;
		let (heard, unheard) = beside((&v, at_v), (&h, at_h), &theirs, 20, seconds);
		assert!(
			heard > 0,
			"in {} seconds the node was never heard, and held the one that would not hear it \
			 for a peer in {} of them",
			seconds,
			unheard
		);
	}

	#[test]
	fn peers_refused_for_want_of_room_holds_not_the_refuser_for_a_peer() {
		// A node that has room for no more peers, with no party filling
		// it: four came, each from a network of its own, and four is what
		// it has room for. None of them makes room for a fifth.
		let v = node(1).with_limits(Limits {
			live: 4,
			..Limits::default()
		});
		let h = node(2);
		let (at_v, at_h) = (public(9, 1), public(7, 200));
		let theirs: Vec<SocketAddr> = (1..=4u8).map(|net| public(net, 1)).collect();
		for from in &theirs {
			assert!(comes(&v, *from, NOW).confirmed.is_some());
		}
		// Another seeks it, for twenty minutes.
		h.know(&[(at_v, NOW, true)]);
		let seconds = 1200;
		let (heard, unheard) = beside((&v, at_v), (&h, at_h), &theirs, 20, seconds);
		// If it is not taken, it does not go on taking the one that
		// refused it for a peer: which holds one of the few places it has
		// for those it seeks, and the one it has for the network of that
		// node, and is where it sends what it has for the chain. (It may
		// take it for one until it has asked and had no answer, once.)
		assert!(
			10 * unheard <= seconds,
			"the node held one that never heard it for a peer in {} of {} seconds, and was \
			 heard in {}",
			unheard,
			seconds,
			heard
		);
	}

	#[test]
	fn peers_heard_ports_of_one_teller_keep_no_host_from_being_tried() {
		// A node has two peers. One tells it of two ports at the host of
		// an honest node, at neither of which there is a node: as many
		// addresses of one host as are tried on the word of peers.
		assert_eq!(Limits::default().per_host, 2);
		let a = node(1);
		let (theirs, honest) = (public(2, 1), public(3, 1));
		assert!(answer_at(&a, theirs, NOW).confirmed.is_some());
		assert!(answer_at(&a, honest, NOW).confirmed.is_some());
		let at = public(7, 200);
		let none_at = [1, 2].map(|port| SocketAddr::new(at.ip(), port)).to_vec();
		a.handle(theirs, peers_to(&a, theirs, none_at), NOW);

		// The other tells it of the honest node, where it is. In twenty
		// minutes the node tries that address: what one peer told of a
		// host is not all that the node will hear of it.
		let hello_to = |send: &[(SocketAddr, Message)]| {
			(send.iter()).any(|(to, message)| *to == at && message.name() == "HELLO")
		};
		let outcome = a.handle(honest, peers_to(&a, honest, vec![at]), NOW);
		let mut tried = hello_to(&outcome.send);
		for second in 1..=1200u64 {
			tried |= hello_to(&a.tick(NOW + second * 1000).send);
		}
		assert!(
			tried,
			"the address of the node, which an honest peer told of, was never tried"
		);
	}

	#[test]
	fn peers_sought_first() {
		// The addresses that the node has itself found a node at before
		// are tried first: those of nodes that came to it are tried when
		// there are not enough of the first.
		let a = node(1).with_limits(Limits {
			outbound: 2,
			..Limits::default()
		});
		a.know(&[
			(addr(2), NOW, false),
			(addr(3), NOW, false),
			(addr(4), NOW, true),
			(addr(5), NOW, true),
			(addr(6), NOW, true),
		]);
		let tried = |now: u64| -> Vec<SocketAddr> {
			let mut to: Vec<SocketAddr> = a.tick(now).send.iter().map(|(to, _)| *to).collect();
			to.sort();
			to
		};
		let found = [addr(4), addr(5), addr(6)];
		let first = tried(NOW);
		assert_eq!(first.len(), 2);
		assert!(first.iter().all(|addr| found.contains(addr)));
		// None answers: the last of the three is tried, and then, as
		// there is no other, one of those that came.
		let next = tried(NOW + 1000);
		assert_eq!(next.len(), 2);
		let last = found.iter().find(|addr| !first.contains(addr)).unwrap();
		assert!(next.contains(last));
		assert!(next.contains(&addr(2)) || next.contains(&addr(3)));

		// A peer that came is not one that the node has found, until the
		// node seeks it and finds it; and it is one from then on.
		let a = node(1);
		assert!(!comes(&a, addr(7), NOW).confirmed.unwrap().peer.sought);
		assert!(
			!answer_at(&a, addr(7), NOW + 1)
				.confirmed
				.unwrap()
				.peer
				.sought
		);
		let mut dropped = Vec::new();
		for second in 1..=100u64 {
			dropped.extend(a.tick(NOW + second * 1000).dropped);
		}
		assert_eq!(dropped.len(), 1);
		assert!(!dropped[0].1.sought);
		let later = NOW + 200_000;
		assert!(answer_at(&a, addr(7), later).confirmed.unwrap().peer.sought);
		for second in 201..=300u64 {
			a.tick(NOW + second * 1000);
		}
		assert!(a.is_empty());
		assert!(
			comes(&a, addr(7), NOW + 301_000)
				.confirmed
				.unwrap()
				.peer
				.sought
		);
	}

	#[test]
	fn peers_v4_only() {
		// Nodes are at IPv4 addresses. What comes from another is not
		// answered, and another is not tried.
		let a = node(1);
		let v6: SocketAddr = "[2001:db8::7]:3737".parse().unwrap();
		let stranger = node(9);
		let hello = stranger.hello(&addr(1), NOW);
		assert_eq!(a.handle(v6, hello.clone(), NOW), Outcome::default());
		assert_eq!(a.handle(addr(9), hello, NOW).send.len(), 1);
		assert_eq!(answer_at(&a, v6, NOW), Outcome::default());
		assert_eq!(comes(&a, v6, NOW), Outcome::default());
		a.seed(&[v6]);
		a.know(&[(v6, NOW, true)]);
		assert_eq!(a.known_len(), 0);
		assert_eq!(a.tick(NOW), Tick::default());
	}

	/// Has `a` look over its peers at the time `now`, as it does each
	/// second: and carries what it sends to the node `c`, which it keeps
	/// as a peer, and what is sent in answer. What it sent.
	fn tick_with(a: &Peers, c: &Peers, now: u64) -> Tick {
		let tick = a.tick(now);
		for (to, message) in &tick.send {
			if *to == addr(9) {
				carry_at(&[(1, a), (9, c)], 1, *to, message.clone(), now);
			}
		}
		tick
	}

	#[test]
	fn peers_forgotten() {
		// An address that was of a peer, and has not been seen for a
		// day, is forgotten: but not before it has been tried as often
		// as an address is before it is tried only now and then. (While
		// the node has another peer: one that has none forgets nothing.)
		const DAY: u64 = 86_400_000;
		const HOUR: u64 = 3_600_000;
		// A time for this test: one with days before it.
		const T: u64 = NOW + 3 * DAY;
		let (a, c) = (node(1).forget_after(DAY), node(9));
		carry_at(&[(1, &a), (9, &c)], 9, addr(1), c.hello(&addr(1), T), T);
		assert_eq!(a.len(), 1);
		// One last seen two days ago, one an hour ago, and one that the
		// node is told of as well, as long ago as the first.
		a.know(&[(addr(2), T - 2 * DAY, true), (addr(3), T - HOUR, true)]);
		a.know(&[(addr(4), T - 2 * DAY, true)]);
		a.seed(&[addr(4)]);
		assert_eq!(a.known_len(), 4);
		let mut tried = Vec::new();
		let mut forgotten = Vec::new();
		for second in 0..=2000u64 {
			let tick = tick_with(&a, &c, T + second * 1000);
			if tick.send.iter().any(|(to, _)| *to == addr(2)) {
				tried.push(second);
			}
			for addr in tick.forgotten {
				forgotten.push((second, addr));
			}
		}
		assert_eq!(a.len(), 1);
		assert_eq!(tried, [0, 2, 6, 14, 30, 62, 126, 254, 510]);
		forgotten.sort();
		assert_eq!(forgotten, [(810, addr(2)), (810, addr(4))]);
		// The one that the node is told of is tried still, and is known
		// of; the other is gone.
		assert_eq!(a.known_len(), 3);
		let tick = tick_with(&a, &c, T + 2010 * 1000);
		let mut to: Vec<SocketAddr> = tick.send.iter().map(|(to, _)| *to).collect();
		to.retain(|to| *to != addr(9));
		to.sort();
		assert_eq!(to, [addr(3), addr(4)]);
		assert_eq!(tick.forgotten, []);

		// The one seen an hour ago is forgotten when that is a day ago.
		let before = tick_with(&a, &c, T + 23 * HOUR - 1000);
		assert_eq!(before.forgotten, []);
		let after = tick_with(&a, &c, T + 23 * HOUR + 400_000);
		assert_eq!(after.forgotten, [addr(3)]);
		assert_eq!(a.known_len(), 2);

		// A node that has no peer at all forgets nothing and gives up on
		// nothing: every address that it has is tried, every five
		// minutes, for as long as it runs. Here for a week.
		let a = node(1).forget_after(DAY);
		a.know(&[(addr(2), T - 2 * DAY, true)]);
		a.anchor(&[addr(3)]);
		let mut tried: Vec<u64> = Vec::new();
		for second in 0..=7 * 86_400u64 {
			let tick = a.tick(T + second * 1000);
			assert_eq!(tick.forgotten, []);
			if tick.send.iter().any(|(to, _)| *to == addr(2)) {
				tried.push(second);
			}
			assert_eq!(
				tick.send.iter().any(|(to, _)| *to == addr(3)),
				tick.send.iter().any(|(to, _)| *to == addr(2))
			);
		}
		assert!(
			tried
				.windows(2)
				.all(|pair| pair[1] - pair[0] <= RETRY_MOST / 1000)
		);
		assert!(*tried.last().unwrap() > 7 * 86_400 - RETRY_MOST / 1000);
		// (The anchor is known of only as one, which it is still.)
		assert_eq!(a.known_len(), 1);

		// A peer that goes quiet is forgotten a day after it was last
		// seen, and not when it is dropped, while there is another.
		let (a, b) = (node(1).forget_after(DAY), node(2));
		carry_at(&[(1, &a), (9, &c)], 9, addr(1), c.hello(&addr(1), T), T);
		carry_at(&[(1, &a), (2, &b)], 1, addr(2), a.hello(&addr(2), T), T);
		let mut forgotten = Vec::new();
		for second in 1..=1000u64 {
			forgotten.extend(tick_with(&a, &c, T + second * 1000).forgotten);
		}
		assert_eq!((a.len(), a.known_len()), (1, 2));
		assert_eq!(forgotten, []);
		assert_eq!(tick_with(&a, &c, T + DAY - 1000).forgotten, []);
		assert_eq!(tick_with(&a, &c, T + DAY + 400_000).forgotten, [addr(2)]);
		assert_eq!(a.known_len(), 1);

		// With no age set, nothing is forgotten.
		let a = node(1);
		a.know(&[(addr(2), 0, true)]);
		for second in 0..=2000u64 {
			assert_eq!(a.tick(T + second * 1000).forgotten, []);
		}
		assert_eq!(a.known_len(), 1);
	}

	#[test]
	fn peers_chain_messages() {
		// A message of the chain is heard from a peer, with a cookie
		// that this node gave its address not long before: and from no
		// other, with no other.
		let node = node(1);
		let (peer, stranger) = (addr(2), addr(3));
		answer_at(&node, peer, NOW);
		let echo = cookie(&node, peer);
		assert!(node.hears(&peer, &echo, NOW));
		assert!(node.hears(&peer, &echo, NOW + COOKIE_WINDOW));
		assert!(!node.hears(&peer, &echo, NOW + 2 * COOKIE_WINDOW));
		assert!(!node.hears(&peer, &[9; 16], NOW));
		assert!(!node.hears(&stranger, &cookie(&node, stranger), NOW));
		assert!(!node.hears(&stranger, &echo, NOW));
		// It can be sent to with the last cookie that it gave: which
		// is none, of a peer that has only asked.
		assert_eq!(node.reachable(), [(peer, [0; 16])]);
		comes(&node, stranger, NOW);
		assert_eq!(node.len(), 2);
		assert_eq!(node.reachable().len(), 2);
		// The chain's messages are nothing to the peers: nothing is
		// sent, and nothing is other than it was.
		let before = node.peers();
		let tip = Message::Tip {
			echo,
			header: crate::header::Header::from_bytes(&[7; 236]),
		};
		let asked = Message::GetHeaders {
			echo,
			from: 1,
			count: 4,
		};
		for message in [tip, asked] {
			assert_eq!(node.handle(peer, message, NOW), Outcome::default());
		}
		assert_eq!(node.peers().len(), before.len());
	}

	#[test]
	fn peers_node_id() {
		let dir = crate::testing::scratch("peers_node_id");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let mut store = Store::open(&dir.join("store")).unwrap();
		let id = node_id(&mut store).unwrap();
		// What is there and is no id is not taken for one: another is
		// made in its place.
		let mut txn = store.begin();
		txn.put(super::NODE_TABLE, super::NODE_ID_KEY, b"short")
			.unwrap();
		txn.commit().unwrap();
		let made = node_id(&mut store).unwrap();
		assert_ne!(made, id);
		assert_eq!(node_id(&mut store).unwrap(), made);
		let _ = fs::remove_dir_all(&dir);

		// Addresses are told apart by the 16 bits that they begin with,
		// and one that is not of IPv4 by none.
		assert_eq!(super::group(&"10.7.3.1:5".parse().unwrap()), [10, 7]);
		assert_eq!(super::group(&"[2001:db8::1]:5".parse().unwrap()), [0, 0]);
	}

	#[test]
	fn peers_stored() {
		let dir = crate::testing::scratch("peers_stored");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("store");
		let mut store = Store::open(&path).unwrap();
		assert_eq!(load(&store).unwrap(), []);

		// The node makes its id once, and has the same one from then on.
		let id = node_id(&mut store).unwrap();
		assert_ne!(id, [0; 32]);
		assert_eq!(node_id(&mut store).unwrap(), id);

		let came = Peer {
			id: [4; 32],
			last_seen: 1_796_251_234_558,
			sought: false,
		};
		let sought = Peer {
			id: [6; 32],
			last_seen: 7,
			sought: true,
		};
		let mut txn = store.begin();
		let first = Peer {
			id: [0; 32],
			last_seen: 1,
			sought: true,
		};
		save(&mut txn, &addr(1), &first).unwrap();
		save(&mut txn, &addr(6), &sought).unwrap();
		// What is saved again takes the place of what was.
		save(&mut txn, &addr(1), &came).unwrap();
		// One at an address that is not an IPv4 one is passed over.
		let v6: SocketAddr = "[2001:db8::7]:3737".parse().unwrap();
		save(&mut txn, &v6, &sought).unwrap();
		// One that was put there before it was kept whether a peer was
		// sought is one that was not; and what is not a peer at all is
		// passed over.
		let mut old = [5; 40];
		old[32..].copy_from_slice(&9u64.to_be_bytes());
		txn.put(PEERS_TABLE, &encode_addr(&addr(5)), &old).unwrap();
		txn.put(PEERS_TABLE, &encode_addr(&addr(7)), &[5; 39])
			.unwrap();
		txn.put(PEERS_TABLE, b"what", &[5; 41]).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut store = Store::open(&path).unwrap();
		assert_eq!(node_id(&mut store).unwrap(), id);
		let old = Peer {
			id: [5; 32],
			last_seen: 9,
			sought: false,
		};
		assert_eq!(
			load(&store).unwrap(),
			[(addr(1), came), (addr(5), old.clone()), (addr(6), sought)]
		);

		// One that is forgotten is there no more.
		let mut txn = store.begin();
		forget(&mut txn, &addr(1)).unwrap();
		forget(&mut txn, &addr(6)).unwrap();
		forget(&mut txn, &addr(9)).unwrap();
		txn.commit().unwrap();
		assert_eq!(load(&store).unwrap(), [(addr(5), old)]);

		// The anchors: none at first, and then those that were last put
		// there, of which an address that is not an IPv4 one is passed
		// over, and no more are taken than there may be.
		assert_eq!(load_anchors(&store).unwrap(), []);
		let mut txn = store.begin();
		save_anchors(&mut txn, &[addr(1)]).unwrap();
		save_anchors(&mut txn, &[addr(2), v6, addr(3), addr(4)]).unwrap();
		txn.commit().unwrap();
		drop(store);
		let mut store = Store::open(&path).unwrap();
		assert_eq!(ANCHORS, 2);
		assert_eq!(load_anchors(&store).unwrap(), [addr(2), addr(3)]);
		let mut txn = store.begin();
		save_anchors(&mut txn, &[]).unwrap();
		txn.commit().unwrap();
		assert_eq!(load_anchors(&store).unwrap(), []);
		assert_eq!(node_id(&mut store).unwrap(), id);
		let _ = fs::remove_dir_all(&dir);
	}
}
