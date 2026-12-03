//! The peers of the node: the other nodes it knows, and how it comes to
//! know them.
//!
//! A peer is a node that has shown that it receives what is sent to its
//! address, by sending back a cookie that was sent there (see `message`).
//! Until it has, nothing is kept of it and nothing is sent to it but a
//! short answer: an address is easily put on a datagram by one who is not
//! there. A cookie is the hash, under a secret of this node, of the
//! address it is sent to and of the time, so that it can be checked when
//! it comes back with nothing kept in between.
//!
//! What is here takes a message and says what is to be sent in answer. It
//! sends nothing itself, and so can be tried without a network.

use crate::blake3;
use crate::error::Error;
use crate::message::{ADDR_LEN, Cookie, Id, MAX_PEERS, Message, decode_addr, encode_addr};
use crate::random;
use crate::store::{Store, Txn};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Mutex;

/// The most peers that are kept.
pub const MAX_TABLE: usize = 1024;
/// How long a cookie is good for, in milliseconds, at the least: it is
/// taken back for as long again at the most.
pub const COOKIE_WINDOW: u64 = 60_000;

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
	peers: HashMap<SocketAddr, Peer>,
	/// The addresses of all the peers that are known of: those above,
	/// and those that the store had when the node started, which are not
	/// peers again until they answer.
	known: HashSet<SocketAddr>,
	/// The peers that have been asked for the peers they know and have
	/// not yet answered: an answer from any other is not taken.
	asked: HashSet<SocketAddr>,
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

	/// The peers, in no order.
	pub fn peers(&self) -> Vec<(SocketAddr, Peer)> {
		let state = self.state.lock().unwrap();
		state
			.peers
			.iter()
			.map(|(addr, peer)| (*addr, peer.clone()))
			.collect()
	}

	/// Notes `addrs` as the addresses of peers that are known of from
	/// before the node started.
	pub fn know(&self, addrs: &[SocketAddr]) {
		let mut state = self.state.lock().unwrap();
		state.known.extend(addrs);
	}

	/// How many peers are known of: those that have answered since the
	/// node started, and those from before that have not.
	pub fn known_len(&self) -> usize {
		self.state.lock().unwrap().known.len()
	}

	/// How many peers there are: those that have answered since the node
	/// started.
	pub fn len(&self) -> usize {
		self.state.lock().unwrap().peers.len()
	}

	pub fn is_empty(&self) -> bool {
		self.len() == 0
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

	/// Takes `message`, which came from `from` at the time `now`, in
	/// milliseconds since the start of 1970.
	pub fn handle(&self, from: SocketAddr, message: Message, now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		match message {
			// From any address, true or not: the answer is no longer than
			// the message, and nothing is kept.
			Message::Hello { id, cookie } => {
				if id != self.id {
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
					outcome.confirmed = self.confirm(from, id, now, true);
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
					outcome.confirmed = self.confirm(from, id, now, false);
					let peers = self.sample(&from, now);
					outcome.send.push((from, Message::Peers { peers }));
				}
			}
			// Taken only from a peer that was asked. Each address that
			// is not of a peer is tried, and becomes one if it answers.
			Message::Peers { peers } => {
				let mut state = self.state.lock().unwrap();
				if state.asked.remove(&from) {
					for addr in peers.into_iter().take(MAX_PEERS) {
						if addr != from && !state.peers.contains_key(&addr) {
							outcome.send.push((addr, self.hello(&addr, now)));
						}
					}
				}
			}
		}
		outcome
	}

	/// Makes the node at `addr` a peer, or if it is one, sets when it was
	/// last seen. With `ask`, it is noted as asked for its peers. Returns
	/// nothing if it is not a peer and there is room for no more.
	fn confirm(&self, addr: SocketAddr, id: Id, now: u64, ask: bool) -> Option<Confirmed> {
		let mut state = self.state.lock().unwrap();
		let new = !state.peers.contains_key(&addr);
		if new && state.peers.len() >= MAX_TABLE {
			return None;
		}
		let peer = Peer { id, last_seen: now };
		state.peers.insert(addr, peer.clone());
		state.known.insert(addr);
		if ask {
			state.asked.insert(addr);
		}
		Some(Confirmed { addr, peer, new })
	}

	/// Peers to tell the node at `to` of: all but itself, or if there are
	/// more than a message holds, some of them, not the same ones for
	/// every node nor at every time.
	fn sample(&self, to: &SocketAddr, now: u64) -> Vec<SocketAddr> {
		let state = self.state.lock().unwrap();
		let mut peers: Vec<SocketAddr> = state
			.peers
			.keys()
			.filter(|addr| *addr != to)
			.copied()
			.collect();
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
	use crate::peers::{COOKIE_WINDOW, MAX_TABLE, Outcome, Peer, Peers, load, node_id, save};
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

	/// Carries messages between `nodes`, each by its number, until none
	/// are left to carry, beginning with `message` from `from` to `to`.
	/// What is sent to an address that is no node's is lost. Returns the
	/// names of the messages, in the order they were taken.
	fn carry(nodes: &[(u16, &Peers)], from: u16, to: SocketAddr, message: Message) -> Vec<String> {
		let mut taken = Vec::new();
		let mut queue = VecDeque::from([(addr(from), to, message)]);
		while let Some((from, to, message)) = queue.pop_front() {
			let Some((n, node)) = nodes.iter().find(|(n, _)| addr(*n) == to) else {
				continue;
			};
			taken.push(format!("{} to {}", message.name(), n));
			for (next, message) in node.handle(from, message, NOW).send {
				queue.push_back((to, next, message));
			}
		}
		taken
	}

	#[test]
	fn peers_handshake() {
		let (a, b) = (node(1), node(2));
		assert!(a.is_empty());

		// Step by step: a makes itself known to b.
		let hello = a.hello(&addr(2), NOW);
		let Outcome { send, confirmed } = b.handle(addr(1), hello, NOW);
		// Nothing is kept of a yet.
		assert_eq!(confirmed, None);
		assert!(b.is_empty());
		assert_eq!(send.len(), 1);
		assert_eq!(send[0].0, addr(1));
		assert_eq!(send[0].1.name(), "HELLO_ACK");

		let Outcome { send, confirmed } = a.handle(addr(2), send[0].1.clone(), NOW);
		let confirmed = confirmed.unwrap();
		assert_eq!(confirmed.addr, addr(2));
		assert_eq!(
			confirmed.peer,
			Peer {
				id: [2; 32],
				last_seen: NOW
			}
		);
		assert!(confirmed.new);
		assert_eq!(
			a.peers(),
			[(
				addr(2),
				Peer {
					id: [2; 32],
					last_seen: NOW
				}
			)]
		);
		assert_eq!(send.len(), 1);
		assert_eq!(send[0].0, addr(2));
		assert_eq!(send[0].1.name(), "GET_PEERS");

		let Outcome { send, confirmed } = b.handle(addr(1), send[0].1.clone(), NOW);
		let confirmed = confirmed.unwrap();
		assert_eq!(
			(confirmed.addr, confirmed.peer.id, confirmed.new),
			(addr(1), [1; 32], true)
		);
		assert_eq!(b.len(), 1);
		// b knows no peer but a, and a is not told of itself.
		assert_eq!(send, [(addr(1), Message::Peers { peers: vec![] })]);

		let outcome = a.handle(addr(2), send[0].1.clone(), NOW);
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
	fn peers_known() {
		// Those from before the node started are known of, and are not
		// peers until they answer.
		let (a, b) = (node(1), node(2));
		assert_eq!((a.known_len(), a.len()), (0, 0));
		a.know(&[addr(2), addr(3), addr(2)]);
		assert_eq!((a.known_len(), a.len()), (2, 0));
		carry(&[(1, &a), (2, &b)], 1, addr(2), a.hello(&addr(2), NOW));
		assert_eq!((a.known_len(), a.len()), (2, 1));
		// One that was not known of is, once it has answered.
		let c = node(4);
		carry(&[(1, &a), (4, &c)], 1, addr(4), a.hello(&addr(4), NOW));
		assert_eq!((a.known_len(), a.len()), (3, 2));
		assert_eq!((c.known_len(), c.len()), (1, 1));
	}

	#[test]
	fn peers_seen_again() {
		let (a, b) = (node(1), node(2));
		let ack = b
			.handle(addr(1), a.hello(&addr(2), NOW), NOW)
			.send
			.remove(0)
			.1;
		assert!(a.handle(addr(2), ack.clone(), NOW).confirmed.unwrap().new);
		let again = a.handle(addr(2), ack, NOW + 9).confirmed.unwrap();
		assert!(!again.new);
		assert_eq!(again.peer.last_seen, NOW + 9);
		assert_eq!(a.peers()[0].1.last_seen, NOW + 9);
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
		assert_eq!(
			a.handle(addr(2), ack.clone(), NOW + 2 * COOKIE_WINDOW),
			Outcome::default()
		);
		assert!(a.is_empty());
		// It is good in the window after the one it was made in.
		assert!(
			a.handle(addr(2), ack.clone(), NOW + COOKIE_WINDOW)
				.confirmed
				.is_some()
		);

		// The same of the cookie that b sent.
		let get = |echo| Message::GetPeers { id: [1; 32], echo };
		assert_eq!(b.handle(addr(1), get([0; 16]), NOW), Outcome::default());
		assert_eq!(b.handle(addr(9), get(cookie), NOW), Outcome::default());
		assert_eq!(
			b.handle(addr(1), get(cookie), NOW + 2 * COOKIE_WINDOW),
			Outcome::default()
		);
		assert!(b.is_empty());
		assert!(b.handle(addr(1), get(cookie), NOW).confirmed.is_some());

		// A cookie is of one node: another, with another secret, makes
		// another for the same address and time.
		let c = node(3);
		assert_ne!(c.hello(&addr(2), NOW), a.hello(&addr(2), NOW));
		assert_ne!(a.hello(&addr(2), NOW), a.hello(&addr(3), NOW));
		assert_ne!(
			a.hello(&addr(2), NOW),
			a.hello(&addr(2), NOW + COOKIE_WINDOW)
		);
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

		let ack = b
			.handle(addr(1), a.hello(&addr(2), NOW), NOW)
			.send
			.remove(0)
			.1;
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
		// peer.
		let a = node(1);
		let hello = a.hello(&addr(1), NOW);
		assert_eq!(a.handle(addr(1), hello, NOW), Outcome::default());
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
		for n in 0..MAX_TABLE as u16 + 5 {
			let from: SocketAddr = format!("10.1.{}.{}:3737", n / 250, n % 250)
				.parse()
				.unwrap();
			let hello = a.hello(&from, NOW);
			let Message::Hello { cookie, .. } = hello else {
				panic!("not a HELLO");
			};
			// Most of them answer a HELLO of this node. Now and then one
			// asks for the peers, which are looked at.
			let n = n as usize;
			if ![
				0,
				1,
				63,
				64,
				65,
				500,
				MAX_TABLE - 1,
				MAX_TABLE,
				MAX_TABLE + 4,
			]
			.contains(&n)
			{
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
		save(
			&mut txn,
			&addr(1),
			&Peer {
				id: [0; 32],
				last_seen: 1,
			},
		)
		.unwrap();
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
