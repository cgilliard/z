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
//! Every second the node looks over them all (`tick`). An address that
//! is due is tried. A peer that has been quiet for a while is sent PING,
//! and one that does not answer several of those is a peer no more. And
//! every so often a peer is asked again for the peers that it knows.
//!
//! What is here takes a message, or the time, and says what is to be
//! sent. It sends nothing itself and has no clock, and so can be tried
//! without a network and without waiting.

use crate::blake3;
use crate::error::Error;
use crate::message::{ADDR_LEN, Cookie, Id, MAX_PEERS, Message, decode_addr, encode_addr};
use crate::random;
use crate::store::{Store, Txn};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;

// All the times here are in milliseconds.

/// The most peers that are kept.
pub const MAX_TABLE: usize = 1024;
/// The most addresses that are tried on the word of a peer alone.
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

/// The table of the store that the peers are kept in, by their addresses.
const PEERS_TABLE: &str = "peers";
/// The table of the store that has what the node keeps of itself.
const NODE_TABLE: &str = "node";
const NODE_ID_KEY: &[u8] = b"id";

/// What is known of a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
	/// What the node calls itself.
	pub id: Id,
	/// When it was last shown to be at its address, in milliseconds since
	/// the start of 1970.
	pub last_seen: u64,
}

/// A peer that has just shown itself to be at its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmed {
	pub addr: SocketAddr,
	pub peer: Peer,
	/// Whether it was not a peer until now.
	pub new: bool,
}

/// What is to be done about a message that came in.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	/// The peer that the message showed to be at its address.
	pub confirmed: Option<Confirmed>,
	/// Whether that is to be put in the store: it is when the peer is
	/// new, and when it has not been for a while.
	pub save: bool,
}

/// What is to be done now that some time has gone by.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tick {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	/// The peers that have not answered for too long, and are peers no
	/// more.
	pub dropped: Vec<(SocketAddr, Peer)>,
}

/// The peers of this node, shared by its threads.
pub struct Peers {
	/// What this node calls itself.
	id: Id,
	/// The key of the cookies: made anew each time the node starts.
	secret: [u8; blake3::KEY_LEN],
	state: Mutex<State>,
}

#[derive(Default)]
struct State {
	/// The peers: the nodes that answer.
	live: HashMap<SocketAddr, Live>,
	/// The addresses that may be of peers, and are tried.
	tried: HashMap<SocketAddr, Tried>,
	/// The peers that have been asked for the peers they know and have
	/// not yet answered: an answer from any other is not taken.
	asked: HashSet<SocketAddr>,
}

/// A peer, and what is kept of it to go on knowing it.
struct Live {
	peer: Peer,
	/// How many PINGs it has been sent since it was last heard from.
	pings: u32,
	/// When it was last asked for the peers that it knows.
	asked: u64,
	/// When it was last put in the store.
	saved: u64,
}

/// An address that may be of a peer.
struct Tried {
	why: Why,
	/// When it is next to be tried.
	next: u64,
	/// How long it was from the last time it was tried to then: nothing,
	/// if it has not been tried.
	wait: u64,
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
		Self {
			id,
			secret,
			state: Mutex::default(),
		}
	}

	/// What this node calls itself.
	pub fn id(&self) -> &Id {
		&self.id
	}

	/// Notes `addrs` as addresses that the node is told to make itself
	/// known to. They are tried from the next tick on.
	pub fn seed(&self, addrs: &[SocketAddr]) {
		self.try_for(addrs, Why::Seed);
	}

	/// Notes `addrs` as the addresses of the peers of the last time the
	/// node ran. They are tried from the next tick on.
	pub fn know(&self, addrs: &[SocketAddr]) {
		self.try_for(addrs, Why::Known);
	}

	fn try_for(&self, addrs: &[SocketAddr], why: Why) {
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		for addr in addrs {
			if state.live.contains_key(addr) {
				continue;
			}
			let tried = state.tried.entry(*addr).or_insert(Tried {
				why,
				next: 0,
				wait: 0,
			});
			// What the node is told of it is told of for good.
			if why == Why::Seed {
				tried.why = why;
			}
		}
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

	/// The cookie for `addr` in the window of time numbered `window`.
	fn cookie(&self, addr: &SocketAddr, window: u64) -> Cookie {
		let mut input = [0; ADDR_LEN + 8];
		input[..ADDR_LEN].copy_from_slice(&encode_addr(addr));
		input[ADDR_LEN..].copy_from_slice(&window.to_be_bytes());
		let hash = blake3::keyed_hash(&self.secret, &input);
		hash[..16].try_into().unwrap()
	}

	/// Whether `cookie` is one that was sent to `addr`, not long before
	/// `now`.
	fn cookie_ok(&self, addr: &SocketAddr, cookie: &Cookie, now: u64) -> bool {
		let window = now / COOKIE_WINDOW;
		*cookie == self.cookie(addr, window)
			|| window > 0 && *cookie == self.cookie(addr, window - 1)
	}

	/// The message that begins making this node known to the one at `to`.
	pub fn hello(&self, to: &SocketAddr, now: u64) -> Message {
		Message::Hello {
			id: self.id,
			cookie: self.cookie(to, now / COOKIE_WINDOW),
		}
	}

	/// The message that asks the peer at `to` whether it is still there.
	fn ping(&self, to: &SocketAddr, now: u64) -> Message {
		Message::Ping {
			cookie: self.cookie(to, now / COOKIE_WINDOW),
		}
	}

	/// Takes `message`, which came from `from` at the time `now`, in
	/// milliseconds since the start of 1970.
	pub fn handle(&self, from: SocketAddr, message: Message, now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		match message {
			// From any address, true or not: the answer is no longer than
			// the message, and nothing is kept.
			Message::Hello { id, cookie } => {
				if id == self.id {
					// This node, by an address it was given as another's.
					self.state.lock().unwrap().tried.remove(&from);
				} else {
					let ack = Message::HelloAck {
						id: self.id,
						echo: cookie,
						cookie: self.cookie(&from, now / COOKIE_WINDOW),
					};
					outcome.send.push((from, ack));
				}
			}
			// The node at `from` has what was sent there: it is a peer,
			// and is asked for the peers it knows.
			Message::HelloAck { id, echo, cookie } => {
				if id != self.id && self.cookie_ok(&from, &echo, now) {
					self.confirm(&mut outcome, from, Some(id), now, true);
					if outcome.confirmed.is_some() {
						let get = Message::GetPeers {
							id: self.id,
							echo: cookie,
						};
						outcome.send.push((from, get));
					}
				}
			}
			// And so has this one: it is a peer, and is answered.
			Message::GetPeers { id, echo } => {
				if id != self.id && self.cookie_ok(&from, &echo, now) {
					self.confirm(&mut outcome, from, Some(id), now, false);
					let peers = self.sample(&from, now);
					outcome.send.push((from, Message::Peers { peers }));
				}
			}
			// Taken only from a peer that was asked. Each address that
			// is not known is tried, and is of a peer if it answers.
			Message::Peers { peers } => {
				let mut state = self.state.lock().unwrap();
				let state = &mut *state;
				if state.asked.remove(&from) {
					let heard = state.tried.values();
					let mut heard = heard.filter(|tried| tried.why == Why::Heard).count();
					for addr in peers.into_iter().take(MAX_PEERS) {
						let known =
							state.live.contains_key(&addr) || state.tried.contains_key(&addr);
						if addr == from || known || heard >= MAX_HEARD {
							continue;
						}
						outcome.send.push((addr, self.hello(&addr, now)));
						let tried = Tried {
							why: Why::Heard,
							next: now + RETRY_FIRST,
							wait: RETRY_FIRST,
						};
						state.tried.insert(addr, tried);
						heard += 1;
					}
				}
			}
			// From any address, as HELLO is.
			Message::Ping { cookie } => {
				outcome.send.push((from, Message::Pong { echo: cookie }));
			}
			// The peer at `from` is still there.
			Message::Pong { echo } => {
				if self.cookie_ok(&from, &echo, now) {
					self.confirm(&mut outcome, from, None, now, false);
				}
			}
		}
		outcome
	}

	/// Notes on `outcome` that the node at `addr` has shown itself to be
	/// there. If it is a peer, it is one that has just been heard from.
	/// If it is not, and has said that it calls itself `id`, it is made
	/// one, unless there is room for no more. With `ask`, it is noted as
	/// asked for its peers.
	fn confirm(
		&self,
		outcome: &mut Outcome,
		addr: SocketAddr,
		id: Option<Id>,
		now: u64,
		ask: bool,
	) {
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		let new = !state.live.contains_key(&addr);
		if new {
			let Some(id) = id else {
				return;
			};
			if state.live.len() >= MAX_TABLE {
				return;
			}
			state.tried.remove(&addr);
			let live = Live {
				peer: Peer { id, last_seen: now },
				pings: 0,
				// It has not been asked for its peers, and is at the
				// next tick if it is not now; nor has it been saved.
				asked: 0,
				saved: 0,
			};
			state.live.insert(addr, live);
		}
		let Some(live) = state.live.get_mut(&addr) else {
			return;
		};
		live.peer.last_seen = now;
		live.pings = 0;
		if let Some(id) = id {
			live.peer.id = id;
		}
		if ask {
			live.asked = now;
			state.asked.insert(addr);
		}
		outcome.save = new || now.saturating_sub(live.saved) >= SAVE_EVERY;
		if outcome.save {
			live.saved = now;
		}
		outcome.confirmed = Some(Confirmed {
			addr,
			peer: live.peer.clone(),
			new,
		});
	}

	/// Looks over the peers and the addresses that are tried, at the
	/// time `now`, and says what is to be sent. It is to be called every
	/// second or so.
	pub fn tick(&self, now: u64) -> Tick {
		let mut tick = Tick::default();
		let mut state = self.state.lock().unwrap();
		let state = &mut *state;
		// The addresses that are due are tried, each less often than the
		// time before; and what a peer told of is given up when it has
		// been tried as seldom as anything is.
		let mut given_up = Vec::new();
		for (addr, tried) in state.tried.iter_mut() {
			if tried.next > now {
				continue;
			}
			if tried.why == Why::Heard && tried.wait >= RETRY_MOST {
				given_up.push(*addr);
				continue;
			}
			tick.send.push((*addr, self.hello(addr, now)));
			tried.wait = match tried.wait {
				0 => RETRY_FIRST,
				wait => (2 * wait).min(RETRY_MOST),
			};
			tried.next = now + tried.wait;
		}
		for addr in given_up {
			state.tried.remove(&addr);
		}
		// The peers that have been quiet are sent PING, and those that
		// have left too many unanswered are peers no more.
		let mut quiet = Vec::new();
		for (addr, live) in state.live.iter_mut() {
			let silence = now.saturating_sub(live.peer.last_seen);
			if silence >= PING_AFTER + PING_AGAIN * live.pings as u64 {
				if live.pings >= PINGS {
					quiet.push(*addr);
					continue;
				}
				tick.send.push((*addr, self.ping(addr, now)));
				live.pings += 1;
			}
			// To ask a peer for its peers is to begin again with it: it
			// answers only one that has its cookie of the moment.
			if now.saturating_sub(live.asked) >= ASK_EVERY {
				tick.send.push((*addr, self.hello(addr, now)));
				live.asked = now;
			}
		}
		// They may come back, and are tried as any address that was of
		// a peer.
		for addr in quiet {
			if let Some(live) = state.live.remove(&addr) {
				tick.dropped.push((addr, live.peer));
			}
			state.asked.remove(&addr);
			let tried = Tried {
				why: Why::Known,
				next: now + RETRY_FIRST,
				wait: RETRY_FIRST,
			};
			state.tried.insert(addr, tried);
		}
		tick
	}

	/// Peers to tell the node at `to` of: all but itself, or if there are
	/// more than a message holds, some of them, not the same ones for
	/// every node nor at every time.
	fn sample(&self, to: &SocketAddr, now: u64) -> Vec<SocketAddr> {
		let state = self.state.lock().unwrap();
		let others = state.live.keys().filter(|addr| *addr != to);
		let mut peers: Vec<SocketAddr> = others.copied().collect();
		drop(state);
		if peers.len() > MAX_PEERS {
			// In the order of a hash that no other node can know.
			let salt = self.cookie(to, now / COOKIE_WINDOW);
			peers.sort_by_cached_key(|addr| {
				let input = [&salt[..], &encode_addr(addr)].concat();
				blake3::keyed_hash(&self.secret, &input)
			});
			peers.truncate(MAX_PEERS);
		}
		peers
	}
}

/// What this node calls itself: what the store has, or if this is the
/// first time the node runs, 32 random bytes, which are put there.
pub fn node_id(store: &mut Store) -> Result<Id, Error> {
	if let Some(id) = store.table(NODE_TABLE)?.get(NODE_ID_KEY)? {
		if let Ok(id) = Id::try_from(id.as_slice()) {
			return Ok(id);
		}
	}
	let id: Id = random::bytes()?;
	let mut txn = store.begin();
	txn.put(NODE_TABLE, NODE_ID_KEY, &id)?;
	txn.commit()?;
	Ok(id)
}

/// Puts the peer at `addr` in the store, over what the store has of it.
pub fn save(txn: &mut Txn, addr: &SocketAddr, peer: &Peer) -> Result<(), Error> {
	let mut value = [0; 40];
	value[..32].copy_from_slice(&peer.id);
	value[32..].copy_from_slice(&peer.last_seen.to_be_bytes());
	txn.put(PEERS_TABLE, &encode_addr(addr), &value)
}

/// The peers that the store has, in the order of their addresses. What
/// is there and is not a peer is passed over.
pub fn load(store: &Store) -> Result<Vec<(SocketAddr, Peer)>, Error> {
	let mut peers = Vec::new();
	store.table(PEERS_TABLE)?.scan(b"", &mut |key, value| {
		if let (Ok(addr), Ok(value)) = (
			<&[u8; ADDR_LEN]>::try_from(key),
			<&[u8; 40]>::try_from(value),
		) {
			let peer = Peer {
				id: value[..32].try_into().unwrap(),
				last_seen: u64::from_be_bytes(value[32..].try_into().unwrap()),
			};
			peers.push((decode_addr(addr), peer));
		}
		true
	})?;
	Ok(peers)
}

#[cfg(test)]
mod test {
	use crate::message::Message;
	use crate::peers::{
		ASK_EVERY, COOKIE_WINDOW, MAX_HEARD, MAX_TABLE, Outcome, PING_AFTER, PING_AGAIN, Peer,
		Peers, RETRY_FIRST, RETRY_MOST, SAVE_EVERY, Tick, load, node_id, save,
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
		let Tick { send, dropped } = node.tick(now);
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
		let seen = Peer {
			id: [2; 32],
			last_seen: NOW,
		};
		assert_eq!(confirmed.addr, addr(2));
		assert_eq!(confirmed.peer, seen);
		assert!(confirmed.new);
		// A new peer is put in the store.
		assert!(outcome.save);
		assert_eq!(a.peers(), [(addr(2), seen)]);
		let send = outcome.send;
		assert_eq!(send.len(), 1);
		assert_eq!(send[0].0, addr(2));
		assert_eq!(send[0].1.name(), "GET_PEERS");

		let outcome = b.handle(addr(1), send[0].1.clone(), NOW);
		let confirmed = outcome.confirmed.unwrap();
		assert_eq!(
			(confirmed.addr, confirmed.peer.id, confirmed.new),
			(addr(1), [1; 32], true)
		);
		assert!(outcome.save);
		assert_eq!(b.len(), 1);
		// b knows no peer but a, and a is not told of itself.
		assert_eq!(outcome.send, [(addr(1), Message::Peers { peers: vec![] })]);

		let outcome = a.handle(addr(2), outcome.send[0].1.clone(), NOW);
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
				"PEERS to 1"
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
		assert!(!again.new);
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
				"PEERS to 3",
				"HELLO to 1",
				"HELLO_ACK to 3",
				"GET_PEERS to 1",
				"PEERS to 3"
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
		let get = |echo| Message::GetPeers { id: [1; 32], echo };
		assert_eq!(b.handle(addr(1), get([0; 16]), NOW), Outcome::default());
		assert_eq!(b.handle(addr(9), get(cookie), NOW), Outcome::default());
		assert_eq!(b.handle(addr(1), get(cookie), old), Outcome::default());
		assert!(b.is_empty());
		assert!(b.handle(addr(1), get(cookie), NOW).confirmed.is_some());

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
		let peers = Message::Peers {
			peers: vec![addr(7), addr(8)],
		};
		assert_eq!(a.handle(addr(2), peers.clone(), NOW), Outcome::default());

		let hello = a.hello(&addr(2), NOW);
		let ack = b.handle(addr(1), hello, NOW).send.remove(0).1;
		a.handle(addr(2), ack, NOW);
		assert_eq!(a.handle(addr(9), peers.clone(), NOW), Outcome::default());
		let outcome = a.handle(addr(2), peers.clone(), NOW);
		assert_eq!(outcome.confirmed, None);
		assert_eq!(
			outcome.send,
			[
				(addr(7), a.hello(&addr(7), NOW)),
				(addr(8), a.hello(&addr(8), NOW))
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
		assert_eq!(a.known_len(), 0);
		assert_eq!(a.tick(NOW + RETRY_MOST), Tick::default());

		let cookie = [0; 16];
		let ack = Message::HelloAck {
			id: [1; 32],
			echo: cookie,
			cookie,
		};
		assert_eq!(a.handle(addr(1), ack, NOW), Outcome::default());
		assert!(a.is_empty());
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
			let hello = a.hello(&from, NOW);
			let Message::Hello { cookie, .. } = hello else {
				panic!("not a HELLO");
			};
			// Most of them answer a HELLO of this node. Now and then one
			// asks for the peers, which are looked at.
			if !looked_at.contains(&n) {
				let ack = Message::HelloAck {
					id: [7; 32],
					echo: cookie,
					cookie: [0; 16],
				};
				let outcome = a.handle(from, ack, NOW);
				assert_eq!(outcome.confirmed.is_some(), n < MAX_TABLE);
				assert_eq!(outcome.send.len(), if n < MAX_TABLE { 1 } else { 0 });
				continue;
			}
			let get = Message::GetPeers {
				id: [7; 32],
				echo: cookie,
			};
			let outcome = a.handle(from, get, NOW);
			assert_eq!(outcome.confirmed.is_some(), n < MAX_TABLE);
			let Message::Peers { peers } = &outcome.send[0].1 else {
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
		a.know(&[addr(2), addr(3), addr(2)]);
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
		a.know(&[addr(2)]);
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
		let peers = Message::Peers {
			peers: vec![addr(7)],
		};
		let outcome = a.handle(addr(2), peers, NOW);
		assert_eq!(outcome.send, [(addr(7), a.hello(&addr(7), NOW))]);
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

		// No more of them are tried at once than there is room for.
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
			let outcome = c.handle(addr(1), Message::Peers { peers }, NOW);
			sent += outcome.send.len();
		}
		assert_eq!(sent, MAX_HEARD);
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

		// The messages themselves: a PING is answered by anyone, with
		// what it came with; and a PONG is taken only with the cookie
		// that was sent, from the address it was sent to, of a peer.
		let now = now + 3 * PING_AFTER;
		let ping = a.tick(now).send.remove(0).1;
		let Message::Ping { cookie } = ping.clone() else {
			panic!("not a PING");
		};
		let stranger = node(9);
		let outcome = stranger.handle(addr(1), ping, now);
		assert_eq!(outcome.send, [(addr(1), Message::Pong { echo: cookie })]);
		assert_eq!(outcome.confirmed, None);
		let pong = Message::Pong { echo: cookie };
		assert_eq!(a.handle(addr(9), pong.clone(), now), Outcome::default());
		let bad = Message::Pong { echo: [0; 16] };
		assert_eq!(a.handle(addr(2), bad, now), Outcome::default());
		let outcome = a.handle(addr(2), pong.clone(), now);
		assert!(outcome.send.is_empty());
		let confirmed = outcome.confirmed.unwrap();
		assert_eq!((confirmed.addr, confirmed.new), (addr(2), false));
		assert_eq!(confirmed.peer.id, [2; 32]);
		// A PONG makes no peer of one that is not.
		let c = node(3);
		let ping = c.ping(&addr(2), now);
		let pong = b.handle(addr(3), ping, now).send.remove(0).1;
		assert_eq!(c.handle(addr(2), pong, now), Outcome::default());
		assert!(c.is_empty());
	}

	#[test]
	fn peers_dropped() {
		// A peer that answers no PING is sent three, and then is a peer
		// no more. It is tried again as an address that was of a peer.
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
				(50, "PING to 2"),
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
		assert_eq!(tick(&both, 1, now + 1000).0, NONE);
	}

	#[test]
	fn peers_asked_again() {
		// Every so often a peer is asked again for the peers it knows,
		// which is to begin again with it; and one that made itself
		// known to this node is asked for the first time at the next
		// tick.
		let (a, b) = (node(1), node(2));
		let nodes = [(1, &a), (2, &b)];
		carry(&nodes, 1, addr(2), a.hello(&addr(2), NOW));
		// b did not ask a, which came to it.
		assert_eq!(tick(&nodes, 2, NOW + 1000).0, ["HELLO to 1"]);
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
	fn peers_stored() {
		let dir = std::env::temp_dir().join("peers_stored");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("store");
		let mut store = Store::open(&path).unwrap();
		assert_eq!(load(&store).unwrap(), []);

		// The node makes its id once, and has the same one from then on.
		let id = node_id(&mut store).unwrap();
		assert_ne!(id, [0; 32]);
		assert_eq!(node_id(&mut store).unwrap(), id);

		let v4 = Peer {
			id: [4; 32],
			last_seen: 1_796_251_234_558,
		};
		let v6 = Peer {
			id: [6; 32],
			last_seen: 7,
		};
		let v6_addr: SocketAddr = "[2001:db8::7]:3737".parse().unwrap();
		let mut txn = store.begin();
		let first = Peer {
			id: [0; 32],
			last_seen: 1,
		};
		save(&mut txn, &addr(1), &first).unwrap();
		save(&mut txn, &v6_addr, &v6).unwrap();
		// What is saved again takes the place of what was.
		save(&mut txn, &addr(1), &v4).unwrap();
		txn.commit().unwrap();
		drop(store);

		let mut store = Store::open(&path).unwrap();
		assert_eq!(node_id(&mut store).unwrap(), id);
		assert_eq!(load(&store).unwrap(), [(addr(1), v4), (v6_addr, v6)]);
		let _ = fs::remove_dir_all(&dir);
	}
}
