//! How a node comes to the chain that its peers have, and tells them
//! of its own: by the messages of the chain ([`crate::message`]).
//!
//! Like the peers ([`crate::peers`]), this reads no clock and no
//! socket: a message that came is given, with the time, and what is
//! to be sent and what is to be kept is given back. Whether a message
//! is to be heard at all, by its echo, is seen to before it is given
//! here.
//!
//! # Headers
//!
//! A node tells each peer of the last header of its chain: when that
//! is a new one, and now and then besides. A peer that does not know
//! the header before it asks for the headers of that chain from its
//! own height on, sixty-four at a time. If the first that comes does
//! not go on from a header that it knows, the two chains parted
//! earlier, and it asks again from further back: by four, then
//! sixteen more, then sixty-four, until one does.
//!
//! Headers that come in another order than they were sent, or not at
//! all, are not waited for long: what has not come is asked for again
//! from where the node has got to.
//!
//! # Blocks
//!
//! What is wanted follows from the headers that are known, and from
//! nothing else: the blocks on the way to the header of the most work,
//! whose transactions are not had ([`Chain::wanted`]). A few are asked
//! for at a time, each of one peer, in parts: the first run of parts
//! says how many bytes there are and what their hash is, and the rest
//! are asked for a run at a time. When all have come, and are the
//! bytes of that hash, they are given to the chain, which holds them
//! to the rules.
//!
//! Transactions that do not hold may be no fault of the block: no
//! header is over the signatures, so a peer can send others than the
//! block's. They are asked for again, of another peer each time. A
//! block that has failed some times, or that nobody sends, is spurned
//! for a while: it and what is after it are not wanted then, and the
//! node goes on to the next best that it knows of. Only for a while,
//! as it may be that the peers that were asked were the ones at fault,
//! or that what was sent was lost on the way.

use crate::body;
use crate::chain::{Chain, Invalid};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::message::{
	Cookie, MAX_ASKED_HEADERS, MAX_ASKED_PARTS, MAX_HEADERS, Message, part_len, parts,
};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

/// How long what was asked for is waited for before it is asked for
/// again, in milliseconds.
pub const ASK_AGAIN: u64 = 2_000;
/// How often a peer is told of the last header, though it is not new.
pub const TELL_EVERY: u64 = 30_000;
/// How many blocks are asked for at once.
pub const FETCHES: usize = 4;
/// How many times a block is asked for again of a peer that does not
/// send it, before it is asked of another: and how many times a block
/// may be sent and not hold, before it is spurned.
pub const TRIES: u32 = 3;
/// How many times headers are asked for again of a peer that does not
/// send them, and of how many peers in turn a block is asked that none
/// of them sends, before it is spurned.
pub const ASKS: u32 = 8;
/// How long a block is spurned for, in milliseconds: after which it
/// is wanted again, as it may have failed by no fault of its own.
pub const SPURN_FOR: u64 = 600_000;

/// What is to be kept: put in the store, or taken out of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Keep {
	/// A header that was taken.
	Header(Header),
	/// The transactions of the block of a header, as they came: which
	/// the chain took.
	Body(Digest, Vec<u8>),
	/// A header whose transactions are to be kept no longer.
	Forget(Digest),
}

/// What is to be done about a message, or now that time has gone by.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	pub keep: Vec<Keep>,
	/// Whether the chain that is kept to is another than it was: the
	/// peers are then to be told of it ([`Sync::announce`]).
	pub moved: bool,
}

/// The headers that are being asked of a peer.
struct Seek {
	/// The height of the next that is waited for, and the height that
	/// was asked up to.
	next: u32,
	until: u32,
	/// How far back the next asking is from, if the headers that come
	/// do not go on from one that is known.
	back: u32,
	asked: u64,
	tries: u32,
}

/// The transactions of a block, as they are being asked of a peer.
struct Fetch {
	peer: SocketAddr,
	/// The hash of all the bytes, and how many there are: as the first
	/// part that came said.
	whole: Option<(Digest, u32)>,
	parts: Vec<Option<Vec<u8>>>,
	/// How many of the parts have been asked for, from the first.
	until: usize,
	asked: u64,
	tries: u32,
}

/// What a node does about the chain's messages.
#[derive(Default)]
pub struct Sync {
	seeks: HashMap<SocketAddr, Seek>,
	fetches: HashMap<Digest, Fetch>,
	/// When each peer was last told of the last header.
	told: HashMap<SocketAddr, u64>,
	/// Who told of each header whose block is not yet had.
	source: HashMap<Digest, SocketAddr>,
	/// How many times each block was sent and did not hold, and of how
	/// many peers it was asked that did not send it.
	failed: HashMap<Digest, u32>,
	unanswered: HashMap<Digest, u32>,
	/// The blocks that are spurned, each with the time until which it
	/// is.
	spurned: HashMap<Digest, u64>,
	/// The bytes of the block that was last asked for, with their
	/// hash: so that they are not made again for each run of parts.
	served: Option<(Digest, Digest, Vec<u8>)>,
}

/// The echo of a message to `to`: the last cookie that it gave this
/// node, if it is among `peers`.
fn echo(peers: &[(SocketAddr, Cookie)], to: &SocketAddr) -> Option<Cookie> {
	peers
		.iter()
		.find(|(addr, _)| addr == to)
		.map(|(_, cookie)| *cookie)
}

impl Sync {
	pub fn new() -> Self {
		Self::default()
	}

	/// Takes `header`, which `from` told of, at the time `now`: and
	/// notes that it is to be kept, if it is new.
	fn take(
		&mut self,
		chain: &mut Chain,
		header: &Header,
		from: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) -> Result<Digest, Invalid> {
		let new = chain.header(&header.id()).is_none();
		let id = chain.take_header(header, now / 1000)?;
		if new {
			outcome.keep.push(Keep::Header(*header));
			self.source.insert(id, from);
		}
		Ok(id)
	}

	/// Asks `peer` for the headers that are being asked of it, from the
	/// next that is waited for.
	fn ask_headers(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		peer: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (Some(seek), Some(echo)) = (self.seeks.get_mut(&peer), echo(peers, &peer)) else {
			self.seeks.remove(&peer);
			return;
		};
		(seek.until, seek.asked) = (seek.next.saturating_add(u32::from(MAX_ASKED_HEADERS)), now);
		let message = Message::GetHeaders {
			echo,
			from: seek.next,
			count: MAX_ASKED_HEADERS,
		};
		outcome.send.push((peer, message));
	}

	/// Asks for the next run of the parts that have not come, of the
	/// transactions of the block `id`.
	fn ask_parts(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(fetch) = self.fetches.get_mut(id) else {
			return;
		};
		let Some(echo) = echo(peers, &fetch.peer) else {
			self.fetches.remove(id);
			return;
		};
		let from = fetch.parts.iter().position(Option::is_none).unwrap_or(0);
		(fetch.until, fetch.asked) = (from + usize::from(MAX_ASKED_PARTS), now);
		let message = Message::GetParts {
			echo,
			id: *id,
			from: from as u16,
			count: MAX_ASKED_PARTS,
		};
		outcome.send.push((fetch.peer, message));
	}

	/// Notes at the time `now` that the block `id` failed: what was
	/// sent as its transactions did not hold. One that has failed often
	/// enough is spurned.
	fn fail(&mut self, id: &Digest, now: u64) {
		self.source.remove(id);
		let failed = self.failed.entry(*id).or_default();
		*failed += 1;
		if *failed >= TRIES {
			self.spurn(id, now);
		}
	}

	/// Notes at the time `now` that the peer that the block `id` was
	/// asked of did not send it. One that enough peers in turn have
	/// not sent is spurned.
	fn unanswered(&mut self, id: &Digest, now: u64) {
		self.source.remove(id);
		let unanswered = self.unanswered.entry(*id).or_default();
		*unanswered += 1;
		if *unanswered >= ASKS {
			self.spurn(id, now);
		}
	}

	/// Spurns the block `id` from the time `now`, for a while: after
	/// which it begins again with nothing against it.
	fn spurn(&mut self, id: &Digest, now: u64) {
		self.spurned.insert(*id, now.saturating_add(SPURN_FOR));
		self.failed.remove(id);
		self.unanswered.remove(id);
	}

	/// The blocks that are spurned at the time `now`.
	fn spurned(&mut self, now: u64) -> HashSet<Digest> {
		self.spurned.retain(|_, until| *until > now);
		self.spurned.keys().copied().collect()
	}

	/// Asks for the blocks that are wanted and are not being asked for,
	/// as far as there is room: each of the peer that told of it, or
	/// of another if that one is a peer no more.
	fn pursue(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		if self.fetches.len() >= FETCHES || peers.is_empty() {
			return;
		}
		let spurned = self.spurned(now);
		for id in chain.wanted(FETCHES, &spurned) {
			if self.fetches.len() >= FETCHES {
				break;
			}
			if self.fetches.contains_key(&id) {
				continue;
			}
			// Of the peer that told of it, the first time: and of
			// another each time that it has failed or was not sent.
			let count =
				|counts: &HashMap<Digest, u32>| counts.get(&id).copied().unwrap_or(0) as usize;
			let turn = count(&self.failed) + count(&self.unanswered);
			let told = self
				.source
				.get(&id)
				.filter(|peer| echo(peers, peer).is_some());
			let peer = told.copied().unwrap_or(peers[turn % peers.len()].0);
			let fetch = Fetch {
				peer,
				whole: None,
				parts: Vec::new(),
				until: 0,
				asked: now,
				tries: 0,
			};
			self.fetches.insert(id, fetch);
			self.ask_parts(peers, &id, now, outcome);
		}
	}

	/// What `chain` has forgotten is to be kept no longer: and has
	/// failed.
	fn forget(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		for id in chain.forgotten() {
			self.fail(&id, now);
			outcome.keep.push(Keep::Forget(id));
		}
	}

	/// Takes `message`, which came from `from` at the time `now`, in
	/// milliseconds, and is to be heard. `peers` are those that can be
	/// sent to, each with the echo of what is sent to it
	/// ([`crate::peers::Peers::reachable`]).
	pub fn handle(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: Message,
		now: u64,
	) -> Outcome {
		let mut outcome = Outcome::default();
		match message {
			Message::Tip { header, .. } => {
				// A header that goes on from none that is known, and is
				// higher than this node's chain: the headers between
				// are asked for.
				let taken = self.take(chain, &header, from, now, &mut outcome);
				let ahead = header.height > chain.height();
				if taken == Err(Invalid::Orphan) && ahead && !self.seeks.contains_key(&from) {
					let seek = Seek {
						next: chain.height() + 1,
						until: 0,
						back: 4,
						asked: now,
						tries: 0,
					};
					self.seeks.insert(from, seek);
					self.ask_headers(peers, from, now, &mut outcome);
				}
			}
			Message::GetHeaders {
				from: first, count, ..
			} => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				let until = first.saturating_add(u32::from(count));
				let header =
					|height: u32| chain.at(height).and_then(|id| chain.header(&id)).copied();
				let mut height = first;
				loop {
					let run = height..until.min(height.saturating_add(MAX_HEADERS as u32));
					let headers: Vec<Header> = run.map_while(header).collect();
					// One with none says that there are none from
					// there: which is said once, of the first.
					let (some, full) = (!headers.is_empty(), headers.len() == MAX_HEADERS);
					if some || height == first {
						let message = Message::Headers {
							echo,
							from: height,
							headers,
						};
						outcome.send.push((from, message));
					}
					height = height.saturating_add(MAX_HEADERS as u32);
					if !full || height >= until {
						break;
					}
				}
			}
			Message::Headers {
				from: first,
				headers,
				..
			} => self.headers(chain, peers, from, first, &headers, now, &mut outcome),
			Message::GetParts {
				id,
				from: first,
				count,
				..
			} => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				if self.served.as_ref().is_none_or(|served| served.0 != id) {
					let Some(body) = chain.body(&id) else {
						return outcome;
					};
					let bytes = body::encode(body);
					self.served = Some((id, hash_in(Domain::Parts, &[&bytes]), bytes));
				}
				let (_, hash, bytes) = self.served.as_ref().expect("what was just made");
				let length = bytes.len() as u32;
				for index in first..first.saturating_add(u16::from(count)) {
					let part = part_len(length, index);
					if part == 0 {
						break;
					}
					let at = usize::from(index) * crate::message::PART_LEN;
					let message = Message::Part {
						echo,
						id,
						hash: *hash,
						length,
						index,
						bytes: bytes[at..at + part].to_vec(),
					};
					outcome.send.push((from, message));
				}
			}
			Message::Part {
				id,
				hash,
				length,
				index,
				bytes,
				..
			} => {
				self.part(
					chain,
					peers,
					from,
					(id, hash, length),
					index,
					bytes,
					now,
					&mut outcome,
				);
			}
			// The messages of the peers are not for this to take.
			_ => {}
		}
		self.pursue(chain, peers, now, &mut outcome);
		outcome
	}

	/// Takes the headers `headers`, which `from` sent as those of its
	/// chain from the height `first` on.
	#[allow(clippy::too_many_arguments)]
	fn headers(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		first: u32,
		headers: &[Header],
		now: u64,
		outcome: &mut Outcome,
	) {
		// Only what was asked for, and only the next of it: what comes
		// before its turn is asked for again when its turn comes.
		if self.seeks.get(&from).is_none_or(|seek| seek.next != first) {
			return;
		}
		for (at, header) in headers.iter().enumerate() {
			let placed = first.checked_add(at as u32) == Some(header.height);
			let taken = match placed {
				true => self.take(chain, header, from, now, outcome),
				false => Err(Invalid::Height),
			};
			let seek = self.seeks.get_mut(&from).expect("a seek that was found");
			match taken {
				Ok(_) => {}
				// The first does not go on from a header that is known:
				// the chains parted earlier, and it is asked from
				// further back. From the first of all, they are not
				// chains of one beginning.
				Err(Invalid::Orphan) if at == 0 && first > 1 => {
					seek.next = first.saturating_sub(seek.back).max(1);
					seek.back = seek.back.saturating_mul(4);
					self.ask_headers(peers, from, now, outcome);
					return;
				}
				Err(_) => {
					self.seeks.remove(&from);
					return;
				}
			}
		}
		let seek = self.seeks.get_mut(&from).expect("a seek that was found");
		(seek.next, seek.tries, seek.asked) = (first + headers.len() as u32, 0, now);
		// Fewer than a message holds are the last that there are.
		if headers.len() < MAX_HEADERS {
			self.seeks.remove(&from);
		} else if seek.next >= seek.until {
			self.ask_headers(peers, from, now, outcome);
		}
	}

	/// Takes the part `index` of the transactions of the block
	/// `whole.0`, whose bytes are said to have the hash `whole.1` and to
	/// be `whole.2` in all.
	#[allow(clippy::too_many_arguments)]
	fn part(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Digest, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, hash, length) = whole;
		// Only of what is being asked of that peer: and of one thing,
		// which is what the first part that came said it was.
		let Some(fetch) = self.fetches.get_mut(&id).filter(|fetch| fetch.peer == from) else {
			return;
		};
		if fetch.whole.is_none() {
			fetch.whole = Some((hash, length));
			fetch.parts = vec![None; parts(length) as usize];
		}
		if fetch.whole != Some((hash, length)) {
			return;
		}
		let Some(part) = fetch.parts.get_mut(usize::from(index)) else {
			return;
		};
		*part = Some(bytes);
		(fetch.asked, fetch.tries) = (now, 0);
		if fetch.parts.iter().any(Option::is_none) {
			// All that was asked for has come: the next run is asked
			// for.
			let come = fetch.parts.iter().take_while(|part| part.is_some()).count();
			if come >= fetch.until {
				self.ask_parts(peers, &id, now, outcome);
			}
			return;
		}
		// All of it: which is to be the bytes of that hash, and the
		// transactions of the block.
		let fetch = self.fetches.remove(&id).expect("a fetch that was found");
		let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		let held = hash_in(Domain::Parts, &[&bytes]) == hash;
		let body = held.then(|| body::decode(&bytes)).flatten();
		let taken = body.map(|body| chain.take_body(&id, body));
		outcome.moved = taken == Some(Ok(true));
		// What the chain has of it is to be kept: though another block,
		// which waited, did not hold when this one came. And what the
		// chain forgot, it tells of.
		match chain.body(&id).is_some() {
			true => {
				outcome.keep.push(Keep::Body(id, bytes));
				self.source.remove(&id);
			}
			false if taken.is_none() => self.fail(&id, now),
			false => {}
		}
		self.forget(chain, now, outcome);
	}

	/// What is to be done at the time `now`: each peer that has not
	/// been told of the last header for a while is told; what was
	/// asked for and has not come is asked for again, or given up; and
	/// the blocks that are wanted are asked for.
	pub fn tick(&mut self, chain: &Chain, peers: &[(SocketAddr, Cookie)], now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		self.told.retain(|peer, _| echo(peers, peer).is_some());
		let due =
			|told: Option<&u64>| told.is_none_or(|told| now.saturating_sub(*told) >= TELL_EVERY);
		let to: Vec<(SocketAddr, Cookie)> = peers
			.iter()
			.filter(|(peer, _)| due(self.told.get(peer)))
			.copied()
			.collect();
		outcome.send.extend(self.announce(chain, &to, now));
		// Headers that have not come.
		let late = |asked: u64| now.saturating_sub(asked) >= ASK_AGAIN;
		let seeking: Vec<SocketAddr> = self
			.seeks
			.iter()
			.filter(|(_, seek)| late(seek.asked))
			.map(|(peer, _)| *peer)
			.collect();
		for peer in seeking {
			let seek = self.seeks.get_mut(&peer).expect("a seek that was found");
			seek.tries += 1;
			match seek.tries > ASKS {
				true => drop(self.seeks.remove(&peer)),
				false => self.ask_headers(peers, peer, now, &mut outcome),
			}
		}
		// And parts.
		let fetching: Vec<Digest> = self
			.fetches
			.iter()
			.filter(|(_, fetch)| late(fetch.asked))
			.map(|(id, _)| *id)
			.collect();
		for id in fetching {
			let fetch = self.fetches.get_mut(&id).expect("a fetch that was found");
			fetch.tries += 1;
			match fetch.tries > TRIES {
				true => {
					self.fetches.remove(&id);
					self.unanswered(&id, now);
				}
				false => self.ask_parts(peers, &id, now, &mut outcome),
			}
		}
		self.pursue(chain, peers, now, &mut outcome);
		outcome
	}

	/// The messages that tell each of `peers` of the last header of
	/// the chain, at the time `now`.
	pub fn announce(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
	) -> Vec<(SocketAddr, Message)> {
		let header = *chain
			.header(&chain.best())
			.expect("the header of the last block");
		let tell = |(peer, echo): &(SocketAddr, Cookie)| {
			(
				*peer,
				Message::Tip {
					echo: *echo,
					header,
				},
			)
		};
		self.told.extend(peers.iter().map(|(peer, _)| (*peer, now)));
		peers.iter().map(tell).collect()
	}
}

#[cfg(test)]
mod test {
	use crate::chain::{Block, COIN, Chain, Network};
	use crate::hash::Digest;
	use crate::message::{Cookie, Message};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::signature::Secret;
	use crate::sync::{
		ASK_AGAIN, ASKS, FETCHES, Keep, Outcome, SPURN_FOR, Sync, TELL_EVERY, TRIES,
	};
	use crate::target::{Schedule, Target};
	use crate::work::Params;
	use std::collections::VecDeque;
	use std::net::SocketAddr;
	use std::sync::OnceLock;

	const BEGAN: u64 = 1_000_000;
	/// The time of the tests, in milliseconds: when a chain of a
	/// hundred blocks is due.
	const NOW: u64 = (BEGAN + 600 * 100) * 1000;

	fn network() -> Network {
		Network {
			began: BEGAN,
			named: [0xaa; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
			},
		}
	}

	/// A key for the tests, of sixteen leaves, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 4))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// The transaction that takes what a block is given.
	fn reward(memo: u8) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(1500 * COIN, memo)],
		}
	}

	/// A transaction that spends the outputs at the positions
	/// `spent`, each of what a block is given, and makes one of all of
	/// it.
	fn spending(spent: &[u64]) -> Transaction {
		let public = key().public();
		let amount = 1500 * COIN;
		let named: Vec<_> = spent
			.iter()
			.map(|position| (commitment(&public.hash(), amount), *position))
			.collect();
		let outputs = vec![paid(amount * spent.len() as u64, 99)];
		let id = Transaction::id_of(&named, &outputs);
		let input = |(leaf, position): (usize, &u64)| Input {
			key: public,
			amount,
			position: *position,
			signature: key().sign(leaf as u32, &id),
		};
		Transaction {
			inputs: spent.iter().enumerate().map(input).collect(),
			outputs,
		}
	}

	/// A node: its chain, what it does about the chain's messages, and
	/// all that it was told to keep.
	struct Node {
		chain: Chain,
		sync: Sync,
		kept: Vec<Keep>,
	}

	/// Some nodes, each a peer of every other, and the messages that
	/// are on their way between them.
	struct Net {
		nodes: Vec<Node>,
		sent: VecDeque<(usize, usize, Message)>,
		now: u64,
		/// How many messages have been sent, and whether the message of
		/// each number is lost.
		count: usize,
		lost: fn(usize) -> bool,
	}

	fn addr(node: usize) -> SocketAddr {
		format!("10.0.0.{}:3737", node + 1).parse().unwrap()
	}

	fn node_of(addr: &SocketAddr) -> usize {
		(0..250).find(|node| self::addr(*node) == *addr).unwrap()
	}

	impl Net {
		fn new(nodes: usize) -> Self {
			let node = |_| Node {
				chain: Chain::new(network()),
				sync: Sync::new(),
				kept: Vec::new(),
			};
			Self {
				nodes: (0..nodes).map(node).collect(),
				sent: VecDeque::new(),
				now: NOW,
				count: 0,
				lost: |_| false,
			}
		}

		/// The peers of the node `of`: all the others, each with a
		/// cookie that says whose it is.
		fn peers(&self, of: usize) -> Vec<(SocketAddr, Cookie)> {
			let others = (0..self.nodes.len()).filter(|other| *other != of);
			others
				.map(|other| (addr(other), [other as u8; 16]))
				.collect()
		}

		/// Does what `outcome` says, which the node `at` came to.
		fn act(&mut self, at: usize, outcome: Outcome) {
			for (to, message) in outcome.send {
				// As it goes on the wire, and is read from it.
				let read = Message::decode(&message.encode()).unwrap();
				assert_eq!(read, message);
				assert!(message.encode().len() < 1200);
				self.count += 1;
				if !(self.lost)(self.count) {
					self.sent.push_back((at, node_of(&to), read));
				}
			}
			self.nodes[at].kept.extend(outcome.keep);
			if outcome.moved {
				self.announce(at);
			}
		}

		/// The node `at` tells its peers of its last header.
		fn announce(&mut self, at: usize) {
			let peers = self.peers(at);
			let node = &mut self.nodes[at];
			let send = node.sync.announce(&node.chain, &peers, self.now);
			let outcome = Outcome {
				send,
				..Outcome::default()
			};
			self.act(at, outcome);
		}

		/// Delivers every message that is on its way, and those that
		/// are sent because of them: how many were delivered.
		fn deliver(&mut self) -> usize {
			let mut delivered = 0;
			while let Some((from, to, message)) = self.sent.pop_front() {
				let peers = self.peers(to);
				let node = &mut self.nodes[to];
				let outcome =
					node.sync
						.handle(&mut node.chain, &peers, addr(from), message, self.now);
				self.act(to, outcome);
				delivered += 1;
			}
			delivered
		}

		/// A second goes by, and every node does what it does then.
		fn tick(&mut self) {
			self.now += 1000;
			for at in 0..self.nodes.len() {
				let peers = self.peers(at);
				let node = &mut self.nodes[at];
				let outcome = node.sync.tick(&node.chain, &peers, self.now);
				self.act(at, outcome);
			}
		}

		/// Lets the nodes go on, for `seconds` at the most, until they
		/// all keep to one chain: whether they came to.
		fn settle(&mut self, seconds: usize) -> bool {
			for _ in 0..seconds {
				self.deliver();
				let best = self.nodes[0].chain.best();
				if self.nodes.iter().all(|node| node.chain.best() == best) {
					return true;
				}
				self.tick();
			}
			false
		}

		/// The node `at` makes a block of `transactions` and takes it:
		/// its id.
		fn grow(&mut self, at: usize, transactions: Vec<Transaction>) -> Digest {
			let chain = &mut self.nodes[at].chain;
			let block = mined(chain, transactions);
			let id = chain.take_header(&block.header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
			id
		}
	}

	/// A block of `transactions` after the last of `chain`, on time,
	/// with its work done.
	fn mined(chain: &Chain, transactions: Vec<Transaction>) -> Block {
		let time = BEGAN + 600 * u64::from(chain.height() + 1);
		let mut block = chain.build(transactions, time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 10_000));
		block
	}

	#[test]
	fn sync_follows() {
		// A node with a chain, and one with none: the second is told
		// of the first's last header, asks for the headers before it
		// and then for the blocks, and comes to the same chain.
		let mut net = Net::new(2);
		for memo in 1..=9 {
			net.grow(0, vec![reward(memo)]);
		}
		net.grow(0, vec![spending(&[0, 1]), reward(10)]);
		net.announce(0);
		assert!(net.settle(3));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!(
			(ours.chain.height(), ours.chain.best()),
			(10, theirs.chain.best())
		);
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		// It was told to keep each header and each block's
		// transactions, and the first node nothing.
		let headers = ours
			.kept
			.iter()
			.filter(|keep| matches!(keep, Keep::Header(_)))
			.count();
		let bodies = ours
			.kept
			.iter()
			.filter(|keep| matches!(keep, Keep::Body(..)))
			.count();
		assert_eq!((headers, bodies, ours.kept.len()), (10, 10, 20));
		assert!(theirs.kept.is_empty());
		// Nothing is being asked for any longer.
		assert!(ours.sync.seeks.is_empty() && ours.sync.fetches.is_empty());
		assert!(ours.sync.source.is_empty());

		// A new block is told of at once: its header goes on from one
		// that is known, and its transactions are asked for.
		let id = net.grow(0, vec![reward(11)]);
		net.announce(0);
		assert!(net.deliver() > 0);
		assert_eq!(net.nodes[1].chain.best(), id);
		// And the node that took it tells its peers in its turn: which
		// know it already.
		assert_eq!(net.nodes[1].kept.len(), 22);
		assert!(net.nodes[0].kept.is_empty());
	}

	#[test]
	fn sync_tells() {
		// A node tells each peer of its last header when it first has
		// the peer, and now and then after: not every second.
		let mut net = Net::new(3);
		net.grow(0, vec![reward(1)]);
		net.tick();
		let tips = |net: &Net| {
			net.sent
				.iter()
				.filter(|(from, _, message)| *from == 0 && message.name() == "TIP")
				.count()
		};
		assert_eq!(tips(&net), 2);
		assert!(net.settle(3));
		assert_eq!(net.nodes[2].chain.height(), 1);
		net.tick();
		assert_eq!(tips(&net), 0);
		net.deliver();
		net.now += TELL_EVERY;
		net.tick();
		assert_eq!(tips(&net), 2);
	}

	#[test]
	fn sync_parted() {
		// Two nodes whose chains parted at the beginning: the one of
		// less work asks for the other's headers from its own height,
		// finds that they do not go on from its own, asks from further
		// back, and takes the other chain.
		let mut net = Net::new(2);
		for memo in 1..=7 {
			net.grow(0, vec![reward(memo)]);
		}
		for memo in 101..=103 {
			net.grow(1, vec![reward(memo)]);
		}
		let theirs = net.nodes[0].chain.best();
		net.announce(0);
		net.announce(1);
		assert!(net.settle(3));
		assert_eq!(net.nodes[1].chain.best(), theirs);
		assert_eq!(net.nodes[1].chain.height(), 7);
		// The node of the greater chain was told of a header that is
		// no higher than its own, and asked for nothing.
		assert!(net.nodes[0].kept.is_empty());
		assert_eq!(net.nodes[0].chain.best(), theirs);
	}

	#[test]
	fn sync_deep() {
		// Chains that part deep under the last header: more than a
		// run of headers back.
		let mut net = Net::new(2);
		for memo in 1..=3 {
			let id = net.grow(0, vec![reward(memo)]);
			let (header, body) = {
				let chain = &net.nodes[0].chain;
				(
					*chain.header(&id).unwrap(),
					chain.body(&id).unwrap().to_vec(),
				)
			};
			let chain = &mut net.nodes[1].chain;
			chain.take_header(&header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(&id, body), Ok(true));
		}
		for memo in 1..=72u32 {
			net.grow(0, vec![reward(memo as u8)]);
		}
		for memo in 1..=70u32 {
			net.grow(1, vec![reward(100 + memo as u8)]);
		}
		assert_eq!(
			(net.nodes[0].chain.height(), net.nodes[1].chain.height()),
			(75, 73)
		);
		let theirs = net.nodes[0].chain.best();
		net.announce(0);
		assert!(net.settle(5));
		assert_eq!(
			(net.nodes[1].chain.best(), net.nodes[1].chain.height()),
			(theirs, 75)
		);
		assert_eq!(
			net.nodes[1].chain.outputs().root(),
			net.nodes[0].chain.outputs().root()
		);
	}

	#[test]
	fn sync_lossy() {
		// With one message in three lost on the way, the nodes still
		// come to one chain: what does not come is asked for again.
		let mut net = Net::new(3);
		net.lost = |count| crate::blake3::hash(&count.to_le_bytes())[0] % 3 == 0;
		for memo in 1..=20 {
			net.grow(0, vec![reward(memo)]);
		}
		net.grow(
			0,
			vec![spending(&(0..12).collect::<Vec<u64>>()), reward(21)],
		);
		net.announce(0);
		assert!(net.settle(600));
		for node in &net.nodes {
			assert_eq!(node.chain.height(), 21);
			assert!(node.sync.fetches.is_empty());
		}
	}

	#[test]
	fn sync_parts() {
		// A block whose transactions are more than one run of parts:
		// the runs are asked for one after another.
		let mut net = Net::new(2);
		for memo in 1..=14 {
			net.grow(0, vec![reward(memo)]);
		}
		let id = net.grow(
			0,
			vec![spending(&(0..14).collect::<Vec<u64>>()), reward(15)],
		);
		let bytes = crate::body::encode(net.nodes[0].chain.body(&id).unwrap());
		assert!(bytes.len() > 32 * 1024);
		net.announce(0);
		assert!(net.settle(3));
		assert_eq!(net.nodes[1].chain.best(), id);
		assert!(net.nodes[1].kept.contains(&Keep::Body(id, bytes)));
		// No more are asked for at once than there is room for.
		let mut net = Net::new(2);
		for memo in 1..=14 {
			net.grow(0, vec![reward(memo)]);
		}
		net.announce(0);
		while net.nodes[1].sync.fetches.is_empty() {
			let (from, to, message) = net.sent.pop_front().unwrap();
			let peers = net.peers(to);
			let node = &mut net.nodes[to];
			let outcome = node
				.sync
				.handle(&mut node.chain, &peers, addr(from), message, NOW);
			net.act(to, outcome);
		}
		assert!(net.nodes[1].sync.fetches.len() <= FETCHES);
		assert!(net.settle(3));
	}

	/// What the node `at` of `net` sends when `message` comes to it
	/// from the node `from`.
	fn answered(net: &mut Net, at: usize, from: usize, message: Message) -> Vec<Message> {
		let peers = net.peers(at);
		let node = &mut net.nodes[at];
		let outcome = node
			.sync
			.handle(&mut node.chain, &peers, addr(from), message, NOW);
		node.kept.extend(outcome.keep);
		outcome
			.send
			.into_iter()
			.map(|(_, message)| message)
			.collect()
	}

	#[test]
	fn sync_serves() {
		// What a node answers: the headers of its chain from a height,
		// four to a message, and the parts of a block.
		let mut net = Net::new(2);
		let ids: Vec<Digest> = (1..=10)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let asked = |from: u32, count: u8| Message::GetHeaders {
			echo: [0; 16],
			from,
			count,
		};
		let sizes = |messages: &[Message]| -> Vec<(u32, usize)> {
			let size = |message: &Message| match message {
				Message::Headers { from, headers, .. } => (*from, headers.len()),
				_ => panic!("not headers"),
			};
			messages.iter().map(size).collect()
		};
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(1, 64))),
			[(1, 4), (5, 4), (9, 2)]
		);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(3, 4))), [(3, 4)]);
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(3, 6))),
			[(3, 4), (7, 2)]
		);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(7, 8))), [(7, 4)]);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(0, 1))), [(0, 1)]);
		// From beyond its chain, one message that says there are none.
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(11, 64))), [(11, 0)]);
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(u32::MAX, 64))),
			[(u32::MAX, 0)]
		);
		// The echo of each is the cookie that the node it answers gave.
		let answer = answered(&mut net, 0, 1, asked(1, 1));
		assert_eq!(answer[0].chain_echo(), Some(&[1; 16]));
		// The parts of a block: of one that it has not, nothing.
		let parts = |id: Digest, from: u16, count: u8| Message::GetParts {
			echo: [0; 16],
			id,
			from,
			count,
		};
		assert_eq!(answered(&mut net, 0, 1, parts(ids[4], 0, 16)).len(), 1);
		assert!(answered(&mut net, 0, 1, parts(ids[4], 1, 16)).is_empty());
		assert!(answered(&mut net, 0, 1, parts([9; 32], 0, 16)).is_empty());
		// And to one that is no peer, or no longer one, nothing.
		assert!(answered(&mut net, 0, 5, asked(1, 4)).is_empty());
		assert!(answered(&mut net, 0, 5, parts(ids[4], 0, 16)).is_empty());
		// A message of the peers' is not this one's to take.
		let ping = Message::Ping {
			cookie: [0; 16],
			echo: [0; 16],
		};
		assert!(answered(&mut net, 0, 1, ping).is_empty());
	}

	#[test]
	fn sync_unasked() {
		// What was not asked for is not taken: headers, and parts.
		let mut net = Net::new(3);
		let id = net.grow(0, vec![reward(1)]);
		let header = *net.nodes[0].chain.header(&id).unwrap();
		let headers = Message::Headers {
			echo: [0; 16],
			from: 1,
			headers: vec![header],
		};
		assert!(answered(&mut net, 1, 0, headers.clone()).is_empty());
		assert!(net.nodes[1].chain.header(&id).is_none());
		let part = |hash: Digest| Message::Part {
			echo: [0; 16],
			id,
			hash,
			length: 5,
			index: 0,
			bytes: vec![0; 5],
		};
		assert!(answered(&mut net, 1, 0, part([1; 32])).is_empty());
		// With the header told of, its block is asked of the node that
		// told: and parts from another are not taken, nor parts of
		// another thing than the first part said.
		let tip = Message::Tip {
			echo: [0; 16],
			header,
		};
		let asked = answered(&mut net, 1, 0, tip);
		assert!(matches!(asked[..], [Message::GetParts { from: 0, .. }]));
		answered(&mut net, 1, 2, part([1; 32]));
		assert!(net.nodes[1].sync.fetches[&id].whole.is_none());
		// Bytes that are not of the hash that they were said to have
		// are no block: it has failed once, and is asked for again.
		let again = answered(&mut net, 1, 0, part([1; 32]));
		assert!(matches!(again[..], [Message::GetParts { from: 0, .. }]));
		assert_eq!(net.nodes[1].sync.failed[&id], 1);
	}

	#[test]
	fn sync_out_of_turn() {
		// Headers that come before their turn are not taken, and those
		// that are not at the height that they are said to be end the
		// asking.
		let mut net = Net::new(2);
		let ids: Vec<Digest> = (1..=6)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let header = |at: usize| *net.nodes[0].chain.header(&ids[at]).unwrap();
		let (second, fifth, last) = (header(1), header(4), header(5));
		let asked = answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: last,
			},
		);
		assert!(matches!(
			asked[..],
			[Message::GetHeaders {
				from: 1,
				count: 64,
				..
			}]
		));
		let headers = |from: u32, header| Message::Headers {
			echo: [0; 16],
			from,
			headers: vec![header],
		};
		assert!(answered(&mut net, 1, 0, headers(5, fifth)).is_empty());
		assert_eq!(net.nodes[1].sync.seeks[&addr(0)].next, 1);
		assert!(net.nodes[1].chain.header(&ids[4]).is_none());
		answered(&mut net, 1, 0, headers(1, second));
		assert!(net.nodes[1].sync.seeks.is_empty());
		assert!(net.nodes[1].chain.header(&ids[1]).is_none());
		// A header that is no higher than the node's own chain is not
		// asked after, whatever it goes on from.
		let low = crate::header::Header {
			before: [7; 32],
			height: 0,
			..last
		};
		assert!(
			answered(
				&mut net,
				1,
				0,
				Message::Tip {
					echo: [0; 16],
					header: low
				}
			)
			.is_empty()
		);
		assert!(net.nodes[1].sync.seeks.is_empty());
	}

	#[test]
	fn sync_spurns() {
		// A block whose transactions never hold is asked for some
		// times, and then is wanted no longer: nor is what is after it.
		let mut net = Net::new(2);
		let first = net.grow(0, vec![reward(1)]);
		let second = net.grow(0, vec![reward(2)]);
		let (one, two) = {
			let chain = &net.nodes[0].chain;
			(
				*chain.header(&first).unwrap(),
				*chain.header(&second).unwrap(),
			)
		};
		// The node that has them sends, for the first, the
		// transactions of another block: which are transactions, and
		// of the hash that it says, and not that block's.
		let wrong = crate::body::encode(&[reward(9)]);
		let hash = crate::hash::hash_in(crate::hash::Domain::Parts, &[&wrong]);
		let part = Message::Part {
			echo: [0; 16],
			id: first,
			hash,
			length: wrong.len() as u32,
			index: 0,
			bytes: wrong,
		};
		for header in [one, two] {
			answered(
				&mut net,
				1,
				0,
				Message::Tip {
					echo: [0; 16],
					header,
				},
			);
		}
		for failed in 1..=TRIES {
			assert!(net.nodes[1].sync.fetches.contains_key(&first));
			answered(&mut net, 1, 0, part.clone());
			// The last time, it is spurned: with nothing against it
			// when it is wanted again.
			let counted = net.nodes[1].sync.failed.get(&first).copied();
			assert_eq!(counted, Some(failed).filter(|failed| *failed < TRIES));
		}
		let node = &net.nodes[1];
		assert!(node.sync.spurned.contains_key(&first));
		assert!(!node.sync.fetches.contains_key(&first));
		let spurned = node.sync.spurned.keys().copied().collect();
		assert!(node.chain.wanted(4, &spurned).is_empty());
		assert_eq!(node.chain.height(), 0);
		// It was told to keep the headers, and no transactions: each
		// time that they were taken, it was told to forget them.
		let forgets = node
			.kept
			.iter()
			.filter(|keep| **keep == Keep::Forget(first))
			.count();
		assert_eq!((forgets as u32, node.kept.len() as u32), (TRIES, 2 + TRIES));
	}

	#[test]
	fn sync_gives_up() {
		// A peer that does not answer is asked again a few times, and
		// then no more: for headers, and for a block.
		let mut net = Net::new(2);
		for memo in 1..=6 {
			net.grow(0, vec![reward(memo)]);
		}
		net.lost = |_| true;
		let far = *net.nodes[0]
			.chain
			.header(&net.nodes[0].chain.best())
			.unwrap();
		answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: far,
			},
		);
		assert_eq!(net.nodes[1].sync.seeks.len(), 1);
		let mut asked = 0;
		for _ in 0..20 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&node.chain, &peers, net.now);
			asked += outcome
				.send
				.iter()
				.filter(|(_, message)| message.name() == "GET_HEADERS")
				.count();
		}
		assert_eq!(asked as u32, ASKS);
		assert!(net.nodes[1].sync.seeks.is_empty());
		// A block: its header is known, and its transactions never
		// come.
		let first = net.nodes[0].chain.at(1).unwrap();
		let near = *net.nodes[0].chain.header(&first).unwrap();
		answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: near,
			},
		);
		assert!(net.nodes[1].sync.fetches.contains_key(&first));
		for _ in 0..40 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			node.sync.tick(&node.chain, &peers, net.now);
		}
		assert!(net.nodes[1].sync.spurned.contains_key(&first));
		assert!(net.nodes[1].sync.fetches.is_empty());
		// Only for a while: it is then wanted again, and asked for.
		net.now += SPURN_FOR;
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let outcome = node.sync.tick(&node.chain, &peers, net.now);
		assert!(node.sync.spurned.is_empty());
		assert!(node.sync.fetches.contains_key(&first));
		assert!(
			outcome
				.send
				.iter()
				.any(|(_, message)| message.name() == "GET_PARTS")
		);
		node.sync.fetches.clear();
		// With no peer at all, nothing is asked for.
		let node = &mut net.nodes[1];
		let outcome = node.sync.tick(&node.chain, &[], net.now);
		assert_eq!(outcome, Outcome::default());
	}
}
