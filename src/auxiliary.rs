//! The leaves that a header's miner's bytes are the root of: by a
//! convention of the nodes, and no rule of the chain.
//!
//! A header has thirty-two bytes that are its miner's own, `aux`
//! ([`crate::header`]). Its work is done over them, so that nobody but
//! its miner could have made them other than they are: but nothing of
//! the chain reads them, and neither does a block's proof, which takes
//! them in only as they are hashed with the rest of the header. A
//! block holds whatever they are, and a node that goes by the chain
//! alone, as one that pays by files does, need never look at them.
//!
//! What is built over the chain reads them as the root of a tree of
//! sixteen leaves of thirty-two bytes each ([`root`]): a node the hash
//! of the two under it, four levels up. A miner with nothing to say
//! leaves every leaf zero, and its bytes are then zero, not the root
//! of sixteen zeros: so a header says at a glance that it has no
//! leaves. What each leaf says is for what reads it: one may be a
//! vote, say, which the miners of a window of blocks are counted by.
//! A leaf is shown to be a header's by the header and the four hashes
//! beside the way up from it.
//!
//! The leaves are in no block, which is what the chain holds to. A
//! node asks a peer for those of a block (GET_LEAVES, which LEAVES
//! answers: [`crate::message`]), and takes them only if it asked that
//! peer, and they are those that the block's header has the root of.
//! It asks for those of the blocks of the chain that it keeps to that
//! votes are counted over ([`crate::consensus`]): of the last
//! [`WINDOW`], and of the window that decided what is in force, which
//! may be all but two windows back. Each is asked of a peer in turn, and again of another after a
//! while, for so many times. It keeps those it has in the store under
//! the block's id, as long as it keeps the block, and gives them to
//! whoever asks.
//!
//! A node's own leaves, which are those of each block that its miner
//! makes, are kept in the store too: and are set at its prompt.

use crate::chain::Chain;
use crate::consensus;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::message::{Cookie, Message};
use crate::store::{Store, Txn};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

/// How many leaves there are, and how many bytes they are together.
pub const LEAVES: usize = 16;
pub const BYTES: usize = 32 * LEAVES;

/// The leaves of a header: in their places, the first leaf first.
pub type Leaves = [Digest; LEAVES];

/// The leaves of a miner with nothing to say.
pub const NONE: Leaves = [[0; 32]; LEAVES];

/// How many of the last blocks of the chain a node asks for the
/// leaves of: a day of them.
pub const WINDOW: u32 = 144;
/// How long, in milliseconds, a node waits for the leaves of a block
/// before it asks another peer, and how many times it asks so; and how
/// long it waits after that, between askings, for as long as the block
/// is of the window. A block's leaves may be had by its miner alone, or
/// by nobody, its miner having stopped: but a node that is not told
/// them soon, as one that comes far behind and asks for many at once,
/// is not to give up on what its peers have.
pub const RETRY: u64 = 2_000;
pub const TRIES: u32 = 16;
pub const LATER: u64 = 60_000;
/// The most blocks whose leaves are asked for at once.
pub const AT_ONCE: usize = 8;

/// The table that leaves are kept in: those of a block under its id,
/// and the node's own under [`OWN_KEY`], which is no id.
pub(crate) const TABLE: &str = "aux";
const OWN_KEY: &[u8] = b"own";

/// What a header's miner's bytes are, with `leaves` for its leaves:
/// the root of their tree, or zero, if every leaf is zero.
pub fn root(leaves: &Leaves) -> Digest {
	if *leaves == NONE {
		return [0; 32];
	}
	let mut level = leaves.to_vec();
	while level.len() > 1 {
		let node = |pair: &[Digest]| hash_in(Domain::Aux, &[&pair[0], &pair[1]]);
		level = level.chunks_exact(2).map(node).collect();
	}
	level[0]
}

/// The hashes that show the leaf at `index` to be of the root of
/// `leaves`: the one beside it, and then the one beside each node
/// above it, the lowest first. Four of them.
pub fn path(leaves: &Leaves, index: usize) -> Vec<Digest> {
	let mut level = leaves.to_vec();
	let mut at = index % LEAVES;
	let mut beside = Vec::new();
	while level.len() > 1 {
		beside.push(level[at ^ 1]);
		let node = |pair: &[Digest]| hash_in(Domain::Aux, &[&pair[0], &pair[1]]);
		level = level.chunks_exact(2).map(node).collect();
		at /= 2;
	}
	beside
}

/// Whether `leaf` is the leaf at `index` of the leaves whose root is
/// `aux`, as `beside` shows ([`path`]).
pub fn shown(aux: &Digest, index: usize, leaf: &Digest, beside: &[Digest]) -> bool {
	if index >= LEAVES || beside.len() != LEAVES.trailing_zeros() as usize {
		return false;
	}
	let mut hash = *leaf;
	for (level, other) in beside.iter().enumerate() {
		hash = match (index >> level) & 1 {
			0 => hash_in(Domain::Aux, &[&hash, other]),
			_ => hash_in(Domain::Aux, &[other, &hash]),
		};
	}
	hash == *aux && *aux != [0; 32]
}

/// The leaves as they are sent and kept: one after another.
pub fn to_bytes(leaves: &Leaves) -> Vec<u8> {
	leaves.concat()
}

/// The leaves that `bytes` are, as they are sent and kept: if they are
/// as many bytes as leaves are.
pub fn from_bytes(bytes: &[u8]) -> Option<Leaves> {
	if bytes.len() != BYTES {
		return None;
	}
	let leaf = |at: usize| bytes[32 * at..32 * at + 32].try_into().unwrap();
	Some(std::array::from_fn(leaf))
}

/// Puts in the store `leaves`, as those of the block of the header `id`.
pub fn save(txn: &mut Txn, id: &Digest, leaves: &Leaves) -> Result<(), Error> {
	txn.put(TABLE, id, &to_bytes(leaves))
}

/// Takes the leaves of the block of the header `id` out of the store,
/// if it has them.
pub fn forget(txn: &mut Txn, id: &Digest) -> Result<(), Error> {
	txn.delete(TABLE, id)?;
	Ok(())
}

/// Puts in the store `leaves`, as the node's own.
pub fn save_own(txn: &mut Txn, leaves: &Leaves) -> Result<(), Error> {
	txn.put(TABLE, OWN_KEY, &to_bytes(leaves))
}

/// The node's own leaves, as the store has them: none, if it has none.
pub fn load_own(store: &Store) -> Result<Leaves, Error> {
	let bytes = store.table(TABLE)?.get(OWN_KEY)?;
	Ok(bytes.as_deref().and_then(from_bytes).unwrap_or(NONE))
}

/// Why leaves that came were not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
	/// They were not asked for, of whoever sent them.
	Unasked,
	/// They are not those that the block's header has the root of.
	Wrong,
}

/// What was asked for the leaves of a block: of whom, when last, and
/// how many times.
struct Asked {
	of: Vec<SocketAddr>,
	at: u64,
	tries: u32,
}

/// What a node has of leaves, beside the store: its own, those of the
/// blocks of the window that it has, and what it has asked for.
pub struct Aux {
	own: Leaves,
	/// Whether its own are other than the store has them.
	unsaved: bool,
	known: HashMap<Digest, Leaves>,
	asked: HashMap<Digest, Asked>,
	/// Which peer is asked next.
	turn: usize,
	/// How many times what it has has changed.
	changes: u64,
}

impl Aux {
	/// With `own` for the node's own leaves, as the store has them.
	pub fn new(own: Leaves) -> Self {
		Aux {
			own,
			unsaved: false,
			known: HashMap::new(),
			asked: HashMap::new(),
			turn: 0,
			changes: 0,
		}
	}

	/// How many times the leaves it has, its own or a block's, have
	/// changed: what is counted from them need not be counted again
	/// while this is what it was.
	pub fn changes(&self) -> u64 {
		self.changes
	}

	/// The node's own leaves: those of each block that its miner makes.
	pub fn own(&self) -> &Leaves {
		&self.own
	}

	/// Sets the node's own leaf at `index` to `value`, and gives the root
	/// of them as they are then.
	pub fn set(&mut self, index: usize, value: Digest) -> Digest {
		if self.own[index] != value {
			self.own[index] = value;
			(self.unsaved, self.changes) = (true, self.changes + 1);
		}
		root(&self.own)
	}

	/// The node's own leaves, if they have been set since this was last
	/// asked: to be put in the store.
	pub fn unsaved(&mut self) -> Option<Leaves> {
		std::mem::take(&mut self.unsaved).then_some(self.own)
	}

	/// The leaves of the block of the header `id`, if the node has them:
	/// here, or in the store.
	pub fn of(&self, chain: &Chain, id: &Digest) -> Option<Leaves> {
		self.known.get(id).copied().or_else(|| chain.leaves(id))
	}

	/// Has `leaves` for those of the block of the header `id`, which
	/// this node's miner made with them: what is to be put in the store,
	/// if they are not none.
	pub fn mined(&mut self, id: &Digest, leaves: &Leaves) -> Option<Leaves> {
		if *leaves == NONE {
			return None;
		}
		self.known.insert(*id, *leaves);
		self.changes += 1;
		Some(*leaves)
	}

	/// Takes `leaves`, which `from` sent as those of the block of the
	/// header `id`: if they were asked of it, and are those that the
	/// header has the root of. They are then to be put in the store.
	pub fn came(
		&mut self,
		chain: &Chain,
		from: &SocketAddr,
		id: &Digest,
		leaves: &Leaves,
	) -> Result<(), Refused> {
		let asked = self
			.asked
			.get(id)
			.is_some_and(|asked| asked.of.contains(from));
		if !asked {
			return Err(Refused::Unasked);
		}
		let aux = chain.header(id).map(|header| header.aux);
		if aux.is_none_or(|aux| aux == [0; 32] || aux != root(leaves)) {
			return Err(Refused::Wrong);
		}
		self.asked.remove(id);
		self.known.insert(*id, *leaves);
		self.changes += 1;
		Ok(())
	}

	/// What is to be asked of `peers` now, at the time `now`, of the
	/// leaves of the blocks of `chain` that votes are counted over, from
	/// the first of the window that decided what is in force: of those whose
	/// headers say they have leaves, which the node does not have, and
	/// has not asked for for a while, or too many times. The newest are
	/// asked for first, no more than [`AT_ONCE`] of them, each of the
	/// next peer in turn. What the node has of blocks that are no longer
	/// of the window is let go: the store has it.
	pub fn wanted(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
	) -> Vec<(SocketAddr, Message)> {
		let height = chain.height();
		// From the first block of the window that decided what is in
		// force on ([`consensus`]): which may be all but two windows
		// back.
		let first = consensus::boundary(height)
			.saturating_sub(WINDOW - 1)
			.max(1);
		let window: Vec<Digest> = (first..=height).filter_map(|at| chain.at(at)).collect();
		let of_window: HashSet<&Digest> = window.iter().collect();
		self.known.retain(|id, _| of_window.contains(id));
		self.asked.retain(|id, _| of_window.contains(id));
		let mut send = Vec::new();
		if peers.is_empty() {
			return send;
		}
		for id in window.iter().rev() {
			if send.len() >= AT_ONCE {
				break;
			}
			let aux = chain.header(id).map_or([0; 32], |header| header.aux);
			if aux == [0; 32] || self.known.contains_key(id) {
				continue;
			}
			match self.asked.get(id) {
				// The store is looked in the first time only.
				None => {
					if let Some(kept) = chain.leaves(id).filter(|kept| root(kept) == aux) {
						self.known.insert(*id, kept);
						self.changes += 1;
						continue;
					}
				}
				Some(asked) => {
					let wait = match asked.tries >= TRIES {
						true => LATER,
						false => RETRY,
					};
					if now < asked.at.saturating_add(wait) {
						continue;
					}
				}
			}
			self.turn = self.turn.wrapping_add(1);
			let (peer, echo) = peers[self.turn % peers.len()];
			let asked = self.asked.entry(*id).or_insert(Asked {
				of: Vec::new(),
				at: now,
				tries: 0,
			});
			if !asked.of.contains(&peer) {
				asked.of.push(peer);
			}
			(asked.at, asked.tries) = (now, asked.tries + 1);
			send.push((peer, Message::GetLeaves { echo, id: *id }));
		}
		send
	}
}

#[cfg(test)]
mod test {
	use super::{
		AT_ONCE, Aux, BYTES, LATER, LEAVES, Leaves, NONE, RETRY, Refused, TRIES, WINDOW,
		from_bytes, load_own, path, root, save, save_own, shown, to_bytes,
	};
	use crate::chain::Chain;
	use crate::chain::test::{grown_with, network};
	use crate::hash::{Digest, Domain, hash_in};
	use crate::message::Message;
	use crate::store::Store;
	use crate::testing::scratch;
	use std::fs;
	use std::net::SocketAddr;

	fn leaves(first: u8) -> Leaves {
		std::array::from_fn(|at| [first.wrapping_add(at as u8); 32])
	}

	fn addr(port: u16) -> SocketAddr {
		SocketAddr::from(([127, 0, 0, 1], port))
	}

	#[test]
	fn aux_fuzz() {
		// The leaves of a block, as bytes, and a great many things that
		// are nearly that: nothing that is read brings the node to a
		// stop, and what is read is written as the bytes that it was
		// read from.
		let samples = [to_bytes(&leaves(1)), to_bytes(&NONE)];
		let read =
			crate::testing::fuzz_decoder("auxiliary::from_bytes", &samples, 20_000, |bytes| {
				let leaves = from_bytes(bytes)?;
				let _ = root(&leaves);
				Some(Some(to_bytes(&leaves)))
			});
		assert!(read > 0);
	}

	#[test]
	fn aux_root() {
		assert_eq!(root(&NONE), [0; 32]);
		// The tree, made level by level.
		let all = leaves(1);
		let node = |left: &Digest, right: &Digest| hash_in(Domain::Aux, &[left, right]);
		let mut level = all.to_vec();
		for _ in 0..4 {
			level = level
				.chunks(2)
				.map(|pair| node(&pair[0], &pair[1]))
				.collect();
		}
		assert_eq!((level.len(), root(&all)), (1, level[0]));
		// Every leaf counts, and so does its place.
		let mut swapped = all;
		swapped.swap(3, 4);
		assert_ne!(root(&swapped), root(&all));
		let mut one = NONE;
		one[15][31] = 1;
		assert_ne!(root(&one), [0; 32]);
		// Each leaf is shown by four hashes, and by no others.
		for (index, leaf) in all.iter().enumerate() {
			let beside = path(&all, index);
			assert_eq!(beside.len(), 4);
			assert!(shown(&root(&all), index, leaf, &beside));
			assert!(!shown(&root(&all), index ^ 1, leaf, &beside));
			assert!(!shown(&root(&all), index, &[0xee; 32], &beside));
			assert!(!shown(&root(&all), index, leaf, &beside[..3]));
		}
		assert!(!shown(&root(&all), LEAVES, &all[0], &path(&all, 0)));
		// Nothing is shown of none.
		assert!(!shown(&[0; 32], 0, &[0; 32], &path(&NONE, 0)));
	}

	#[test]
	fn aux_bytes() {
		let all = leaves(7);
		let bytes = to_bytes(&all);
		assert_eq!((bytes.len(), &bytes[32..64]), (BYTES, &[8; 32][..]));
		assert_eq!(from_bytes(&bytes), Some(all));
		assert_eq!(from_bytes(&bytes[1..]), None);
		assert_eq!(from_bytes(&[bytes.clone(), vec![0]].concat()), None);
	}

	#[test]
	fn aux_own() {
		let dir = scratch("aux_own");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let path = dir.join("store");
		let mut store = Store::open(&path).unwrap();
		assert_eq!(load_own(&store).unwrap(), NONE);
		let mut aux = Aux::new(NONE);
		assert_eq!(aux.unsaved(), None);
		let mut set = NONE;
		set[3] = [3; 32];
		assert_eq!(aux.set(3, [3; 32]), root(&set));
		assert_eq!(aux.set(3, [3; 32]), root(&set));
		assert_eq!((*aux.own(), aux.unsaved()), (set, Some(set)));
		assert_eq!(aux.unsaved(), None);
		let mut txn = store.begin();
		save_own(&mut txn, &set).unwrap();
		// A block's leaves are not the node's own.
		save(&mut txn, &[1; 32], &leaves(1)).unwrap();
		txn.commit().unwrap();
		drop(store);
		let store = Store::open(&path).unwrap();
		assert_eq!(load_own(&store).unwrap(), set);
		// Back to nothing, the root is zero again.
		let mut aux = Aux::new(set);
		assert_eq!(aux.set(3, [0; 32]), [0; 32]);
	}

	/// A chain of `count` blocks, those of the heights in `with` with
	/// leaves: and the ids of its blocks, the first first.
	fn chain_of(count: u32, with: &[u32]) -> (Chain, Vec<Digest>) {
		let mut chain = Chain::new(network());
		let ids = (1..=count)
			.map(|height| {
				let given = leaves(height as u8);
				let aux = if with.contains(&height) {
					root(&given)
				} else {
					[0; 32]
				};
				grown_with(&mut chain, aux)
			})
			.collect();
		(chain, ids)
	}

	#[test]
	fn aux_asked() {
		let (chain, ids) = chain_of(5, &[2, 4, 5]);
		let peers = [(addr(1), [1; 16]), (addr(2), [2; 16])];
		let mut aux = Aux::new(NONE);
		// Nobody to ask: nothing is asked.
		assert!(aux.wanted(&chain, &[], 0).is_empty());
		// The newest first, each of the next peer, with its echo.
		let asked = aux.wanted(&chain, &peers, 0);
		let wanted = |id: &Digest, (to, echo): (SocketAddr, [u8; 16])| {
			(to, Message::GetLeaves { echo, id: *id })
		};
		assert_eq!(
			asked,
			[
				wanted(&ids[4], peers[1]),
				wanted(&ids[3], peers[0]),
				wanted(&ids[1], peers[1]),
			]
		);
		// Not again until it is time; then of the next peer.
		assert!(aux.wanted(&chain, &peers, RETRY - 1).is_empty());
		let again = aux.wanted(&chain, &peers, RETRY);
		assert_eq!(again[0], wanted(&ids[4], peers[0]));
		// What was not asked of a peer is not taken from it, and what is
		// not the header's is not taken at all.
		let refused = aux.came(&chain, &addr(3), &ids[4], &leaves(5));
		assert_eq!(refused, Err(Refused::Unasked));
		let wrong = aux.came(&chain, &addr(2), &ids[4], &leaves(6));
		assert_eq!(wrong, Err(Refused::Wrong));
		// Of either peer it was asked of.
		assert_eq!(aux.came(&chain, &addr(2), &ids[4], &leaves(5)), Ok(()));
		assert_eq!(aux.of(&chain, &ids[4]), Some(leaves(5)));
		assert_eq!(aux.came(&chain, &addr(1), &ids[3], &leaves(4)), Ok(()));
		// Taken, it is asked for no more, and nor is it asked for again.
		assert_eq!(
			aux.came(&chain, &addr(2), &ids[4], &leaves(5)),
			Err(Refused::Unasked)
		);
		let left = aux.wanted(&chain, &peers, 2 * RETRY);
		assert_eq!(left.len(), 1);
		assert!(matches!(left[0].1, Message::GetLeaves { id, .. } if id == ids[1]));
		// A block whose leaves never come is asked for so many times, and
		// then less often, for as long as it is of the window: never given
		// up on.
		let mut times = 3;
		for at in 3..3 + u64::from(TRIES) {
			times += aux.wanted(&chain, &peers, at * RETRY).len();
		}
		assert_eq!(times, TRIES as usize);
		let end = (3 + u64::from(TRIES)) * RETRY;
		assert!(aux.wanted(&chain, &peers, end + RETRY).is_empty());
		assert_eq!(aux.wanted(&chain, &peers, end + LATER).len(), 1);
		assert!(aux.wanted(&chain, &peers, end + LATER + RETRY).is_empty());
		assert_eq!(aux.wanted(&chain, &peers, end + 2 * LATER).len(), 1);
		// A block that has none, and one of no chain, have none to take.
		let none = aux.came(&chain, &addr(1), &ids[0], &NONE);
		assert_eq!(none, Err(Refused::Unasked));
		assert_eq!(aux.of(&chain, &ids[0]), None);
	}

	#[test]
	fn aux_window() {
		// More blocks with leaves than are asked for at once, and more
		// than the two windows: the one that decided, from the height
		// 145 to 288, and the one that runs.
		let count = 2 * WINDOW + 3;
		let with: Vec<u32> = (1..=count).collect();
		let (mut chain, ids) = chain_of(count, &with);
		let peers = [(addr(1), [1; 16])];
		let mut aux = Aux::new(NONE);
		let mut asked = Vec::new();
		let mut now = 0;
		loop {
			let send = aux.wanted(&chain, &peers, now);
			if send.is_empty() {
				break;
			}
			assert!(send.len() <= AT_ONCE);
			for (_, message) in send {
				let Message::GetLeaves { id, .. } = message else {
					panic!("not GET_LEAVES");
				};
				let height = ids.iter().position(|at| *at == id).unwrap() as u32 + 1;
				assert_eq!(
					aux.came(&chain, &addr(1), &id, &leaves(height as u8)),
					Ok(())
				);
				asked.push(height);
			}
			now += 1;
		}
		// The windows', the newest first: and none before them.
		let window: Vec<u32> = (WINDOW + 1..=count).rev().collect();
		assert_eq!(asked, window);
		// Mined here, a block's leaves are had without asking: and the
		// node's own that are none are not kept.
		let id = grown_with(&mut chain, root(&leaves(9)));
		assert_eq!(aux.mined(&id, &leaves(9)), Some(leaves(9)));
		assert_eq!(aux.mined(&[1; 32], &NONE), None);
		// What is out of the windows is let go.
		assert_eq!(aux.mined(&ids[0], &leaves(1)), Some(leaves(1)));
		assert!(aux.wanted(&chain, &peers, now).is_empty());
		assert_eq!(aux.of(&chain, &ids[0]), None);
		let first = WINDOW as usize;
		assert_eq!(aux.of(&chain, &ids[first]), Some(leaves(first as u8 + 1)));
	}
}
