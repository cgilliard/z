//! The chain, as a node keeps it: the headers that it has taken, the
//! blocks that it has applied, and the outputs as they are after the
//! last of them. As built, it holds every block to the rules as they
//! are outside any proof: a node of this kind checks all of a block
//! itself, and asks no proof of it.
//!
//! Nothing here reads a clock, a socket or a file: the time is given,
//! and what is taken is given. So every rule is tried with a time of
//! the test's own.
//!
//! # A header
//!
//! Is taken if the header before it is known, and it is one more in
//! height; its time is after the middle one of the eleven before it,
//! and no more than two hours after now; and its work was done, and
//! meets the target that follows from the headers before it
//! ([`crate::target`]). The target is looked at first, by the mix that
//! the header claims, which costs two hashes: only a header that would
//! meet it has its work done again.
//!
//! # A block
//!
//! A header says what its block does in two hashes: of all that it
//! spends and makes ([`body_of`]), and of the state after it
//! ([`state_of`]). A body is taken for a header's by being applied
//! ([`crate::outputs`]) with what a block of that height is given
//! ([`subsidy`]), and coming to both. One that does not is forgotten,
//! and the header is none the worse: the signatures are in no header,
//! so another body may yet be its.
//!
//! # Which chain
//!
//! The one of the most work ([`crate::target::Work`]) among those whose
//! every block is had and holds. Where blocks come that make another
//! branch the greater, the blocks of this one are taken back to where
//! the two part, and the other's applied: and if one of those does not
//! hold, all is put back as it was.

use crate::body;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::{self, Header};
use crate::logic::Refused;
use crate::outputs::{Outputs, Record};
use crate::payment::Transaction;
use crate::store::{Store, Txn};
use crate::target::{Schedule, Target, Work};
use crate::tree::{HEIGHT_MOST, Tree};
use crate::work::{self, Params};
use std::collections::{HashMap, HashSet};

/// How many seconds after now a header's time may be.
pub const AHEAD: u64 = 2 * 3600;

/// Of how many headers before it a header's time is to be after the
/// middle one.
pub const MEDIAN: usize = 11;

/// A coin, in the units that amounts are in.
pub const COIN: u64 = 10_000_000_000;

/// How many blocks each of the first two spans of what is given is:
/// three and a half years.
const SPAN: u32 = 183_960;

/// What a block of the height `height` is given, beside what its
/// transactions leave: 1,500 coins for each of the first span of
/// blocks, 500 for each of the second, 7 for each of a thousand years
/// of blocks after that, and then nothing. The beginning is given
/// nothing.
pub fn subsidy(height: u32) -> u64 {
	match height {
		0 => 0,
		height if height <= SPAN => 1500 * COIN,
		height if height <= 2 * SPAN => 500 * COIN,
		height if height <= 2 * SPAN + 52_560_000 => 7 * COIN,
		_ => 0,
	}
}

/// What a header says its block does: when `spends` is the hash of all
/// that it spends, and `makes` of all that it makes
/// ([`crate::logic::Registers`]).
pub fn body_of(spends: &Digest, makes: &Digest) -> Digest {
	hash_in(Domain::Body, &[spends, makes])
}

/// What a header says the state is after its block: when the roots of
/// the outputs and of the names are `outputs` and `names`.
pub fn state_of(outputs: &Digest, names: &Digest) -> Digest {
	hash_in(Domain::State, &[outputs, names])
}

/// A network: what its chain begins from, and what it goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
	/// The time of the beginning.
	pub began: u64,
	/// What the first header holds for its miner's bytes: which is
	/// what tells one network from another.
	pub named: Digest,
	pub schedule: Schedule,
	pub work: Params,
}

/// A block: its header, and its transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
	pub header: Header,
	pub body: Vec<Transaction>,
}

/// Why a header or a body is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
	/// A header whose header before is not known.
	Orphan,
	/// One that is not one more in height than the header before.
	Height,
	/// One whose time is not after the middle one of those before.
	Early,
	/// One whose time is too far after now.
	Late,
	/// One whose work, as it claims it, does not meet its target.
	Target,
	/// One whose mix is not what its work comes to.
	Work,
	/// A body for a header that is not known.
	NoHeader,
	/// A body that does not spend and make what its header says.
	Body,
	/// One that leaves another state than its header says.
	State,
	/// One that a rule of what a block may do refuses.
	Refused(Refused),
}

/// A header that was taken.
struct Known {
	header: Header,
	/// The work of its chain, from the beginning to it.
	sum: Work,
	/// Its block's transactions, if they are had: which are held to
	/// the rules when the block is applied, and not before.
	body: Option<Vec<Transaction>>,
}

/// A block that is applied, and what takes it back: the outputs that
/// it spent, and the next position as it was before it.
struct Applied {
	id: Digest,
	taken: Vec<(u64, Record)>,
	next: u64,
}

/// The chain.
pub struct Chain {
	network: Network,
	/// The id of the beginning, and the root of the names: of which
	/// there are none yet.
	began: Digest,
	names: Digest,
	known: HashMap<Digest, Known>,
	/// The headers that are known after each.
	after: HashMap<Digest, Vec<Digest>>,
	/// The blocks of the chain that is kept to, from the first after
	/// the beginning.
	applied: Vec<Applied>,
	outputs: Outputs,
	/// The headers whose transactions were forgotten, for not holding,
	/// since that was last asked.
	forgotten: Vec<Digest>,
}

impl Network {
	/// The first header: of no block before it, with nothing spent or
	/// made, and no work.
	pub fn beginning(&self) -> Header {
		let names = Tree::new(HEIGHT_MOST, Domain::Names).root();
		Header {
			before: [0; 32],
			height: 0,
			time: self.began,
			body: body_of(&[0; 32], &[0; 32]),
			state: state_of(&Outputs::new().root(), &names),
			statement: [0; 32],
			aux: self.named,
			mix: [0; 32],
			nonce: [0; 32],
		}
	}
}

impl Chain {
	/// The chain of `network`, with its beginning and nothing after.
	pub fn new(network: Network) -> Self {
		let header = network.beginning();
		let began = header.id();
		let first = Known {
			header,
			sum: Work::default(),
			body: Some(Vec::new()),
		};
		Self {
			network,
			began,
			names: Tree::new(HEIGHT_MOST, Domain::Names).root(),
			known: HashMap::from([(began, first)]),
			after: HashMap::new(),
			applied: Vec::new(),
			outputs: Outputs::new(),
			forgotten: Vec::new(),
		}
	}

	/// The id of the last block of the chain that is kept to.
	pub fn best(&self) -> Digest {
		self.applied.last().map_or(self.began, |applied| applied.id)
	}

	/// Its height.
	pub fn height(&self) -> u32 {
		self.applied.len() as u32
	}

	/// The id of the block of that chain at the height `height`.
	pub fn at(&self, height: u32) -> Option<Digest> {
		match height.checked_sub(1) {
			None => Some(self.began),
			Some(before) => self.applied.get(before as usize).map(|applied| applied.id),
		}
	}

	/// The outputs as they are after the last block.
	pub fn outputs(&self) -> &Outputs {
		&self.outputs
	}

	/// The header of the id `id`, if it is known.
	pub fn header(&self, id: &Digest) -> Option<&Header> {
		self.known.get(id).map(|known| &known.header)
	}

	/// The transactions of the block of the id `id`, if they are had.
	pub fn body(&self, id: &Digest) -> Option<&[Transaction]> {
		self.known.get(id)?.body.as_deref()
	}

	/// The work of the chain from the beginning to the header `id`.
	pub fn work(&self, id: &Digest) -> Option<Work> {
		self.known.get(id).map(|known| known.sum)
	}

	/// The target of a header after the header `id`.
	pub fn target_after(&self, id: &Digest) -> Option<Target> {
		let header = self.header(id)?;
		Some(
			self.network
				.schedule
				.after(self.network.began, header.height, header.time),
		)
	}

	/// The middle one of the times of the header `id` and those before
	/// it, eleven in all, or as many as there are: after which the
	/// time of a header after `id` is to be.
	fn middle(&self, id: &Digest) -> u64 {
		let mut times = Vec::with_capacity(MEDIAN);
		let mut at = self.known.get(id);
		while let Some(known) = at.filter(|_| times.len() < MEDIAN) {
			times.push(known.header.time);
			at = self.known.get(&known.header.before);
		}
		times.sort();
		times[times.len() / 2]
	}

	/// Takes the header `header`, at the time `now`: its id is given.
	/// One that is known already is taken again, with nothing done.
	pub fn take_header(&mut self, header: &Header, now: u64) -> Result<Digest, Invalid> {
		self.admit(header, Some(now))
	}

	/// Takes a header that was taken once before, and kept: it is held
	/// to what is cheap to see, and its work is not done again.
	pub fn restore(&mut self, header: &Header) -> Result<Digest, Invalid> {
		self.admit(header, None)
	}

	/// Takes `header`: at the time `now`, with its work looked at, or
	/// with no time, as one that was held to all of that before.
	fn admit(&mut self, header: &Header, now: Option<u64>) -> Result<Digest, Invalid> {
		let id = header.id();
		if self.known.contains_key(&id) {
			return Ok(id);
		}
		let before = self.known.get(&header.before).ok_or(Invalid::Orphan)?;
		if before.header.height.checked_add(1) != Some(header.height) {
			return Err(Invalid::Height);
		}
		if header.time <= self.middle(&header.before) {
			return Err(Invalid::Early);
		}
		let (network, earlier) = (&self.network, &before.header);
		let target = network
			.schedule
			.after(network.began, earlier.height, earlier.time);
		if let Some(now) = now {
			if header.time > now.saturating_add(AHEAD) {
				return Err(Invalid::Late);
			}
			// The target by what the header claims, and then the work.
			let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
			if !target.met(&claimed) {
				return Err(Invalid::Target);
			}
			if header.worked(&network.work) != Some(claimed) {
				return Err(Invalid::Work);
			}
		}
		let known = Known {
			header: *header,
			sum: before.sum.with(&target.work()),
			body: None,
		};
		self.known.insert(id, known);
		self.after.entry(header.before).or_default().push(id);
		Ok(id)
	}

	/// Whether the header `id` is of the chain that is kept to.
	fn kept(&self, id: &Digest) -> bool {
		self.known
			.get(id)
			.is_some_and(|known| self.at(known.header.height) == Some(*id))
	}

	/// The blocks from the chain that is kept to, through the header
	/// `id`, to the header of the most work that can be come to from
	/// it: all of whose transactions are had. Nothing, if those of
	/// `id` or of a block before it are not.
	fn way(&self, id: &Digest) -> Option<Vec<Digest>> {
		// Onward from it, to the most work.
		let (mut most, mut onward) = (*id, vec![*id]);
		while let Some(at) = onward.pop() {
			if self.known[&at].sum > self.known[&most].sum {
				most = at;
			}
			let after = self.after.get(&at).into_iter().flatten();
			onward.extend(after.filter(|after| self.known[*after].body.is_some()));
		}
		// And back from there, to the chain.
		let mut way = Vec::new();
		let mut at = most;
		while !self.kept(&at) {
			let known = &self.known[&at];
			known.body.as_ref()?;
			way.push(at);
			at = known.header.before;
		}
		way.reverse();
		Some(way)
	}

	/// Applies the block of the header `id`, which is after the last
	/// block of the chain that is kept to, and whose transactions are
	/// had.
	fn apply(&mut self, id: &Digest) -> Result<(), Invalid> {
		let known = &self.known[id];
		let (header, body) = (
			&known.header,
			known.body.as_ref().expect("a body that is had"),
		);
		let next = self.outputs.next();
		let spent = body.iter().flat_map(|transaction| &transaction.inputs);
		let record = |position: u64| {
			self.outputs
				.record(position)
				.map(|record| (position, *record))
		};
		let taken: Vec<(u64, Record)> = spent.filter_map(|input| record(input.position)).collect();
		let given = subsidy(header.height);
		let done = self.outputs.apply(header.height, given, [0; 32], body);
		let done = done.map_err(Invalid::Refused)?;
		// What it spends and makes, and what it leaves, are to be what
		// the header says: or it is taken back.
		let said = [
			(
				body_of(&done.logic.spends, &done.logic.makes),
				header.body,
				Invalid::Body,
			),
			(
				state_of(&self.outputs.root(), &self.names),
				header.state,
				Invalid::State,
			),
		];
		for (is, to_be, invalid) in said {
			if is != to_be {
				self.outputs.undo(&taken, next);
				return Err(invalid);
			}
		}
		self.applied.push(Applied {
			id: *id,
			taken,
			next,
		});
		Ok(())
	}

	/// Takes back the last block of the chain that is kept to: its id
	/// is given.
	fn take_back(&mut self) -> Digest {
		let last = self.applied.pop().expect("a block that is applied");
		self.outputs.undo(&last.taken, last.next);
		last.id
	}

	/// Takes `body` for the transactions of the block of the header
	/// `id`. They are held to the rules when the block can be applied:
	/// which is when its chain is of more work than the one that is
	/// kept to, and all the blocks of it are had. Whether the chain
	/// that is kept to is then another is given. If a block does not
	/// hold, its transactions are forgotten, and all is as it was.
	pub fn take_body(&mut self, id: &Digest, body: Vec<Transaction>) -> Result<bool, Invalid> {
		let known = self.known.get_mut(id).ok_or(Invalid::NoHeader)?;
		if known.body.is_some() {
			return Ok(false);
		}
		known.body = Some(body);
		let Some(way) = self.way(id) else {
			return Ok(false);
		};
		let Some(last) = way.last() else {
			return Ok(false);
		};
		if self.known[last].sum <= self.known[&self.best()].sum {
			return Ok(false);
		}
		// Back to where the two chains part, and on along the other.
		let parted = self.known[&way[0]].header.height - 1;
		let mut back = Vec::new();
		while self.height() > parted {
			back.push(self.take_back());
		}
		for (done, id) in way.iter().enumerate() {
			if let Err(invalid) = self.apply(id) {
				for _ in 0..done {
					self.take_back();
				}
				for id in back.iter().rev() {
					self.apply(id).expect("a block that was applied");
				}
				self.known.get_mut(id).expect("a header that is known").body = None;
				self.forgotten.push(*id);
				return Err(invalid);
			}
		}
		Ok(true)
	}

	/// The headers whose blocks are wanted, the lowest first, `most` of
	/// them at the most: those on the way to the header of the most
	/// work that is known, if that is more work than the chain that is
	/// kept to, whose transactions are not had. A header in `spurned`,
	/// and any after it, is not on the way to anything: so that what
	/// cannot be had, or does not hold, does not keep a node from the
	/// next best.
	pub fn wanted(&self, most: usize, spurned: &HashSet<Digest>) -> Vec<Digest> {
		let least = self.known[&self.best()].sum;
		let mut ahead: Vec<(&Digest, &Known)> = self
			.known
			.iter()
			.filter(|(_, known)| known.sum > least)
			.collect();
		ahead.sort_by(|a, b| b.1.sum.cmp(&a.1.sum).then(a.0.cmp(b.0)));
		for (id, _) in ahead {
			// Back from it to the chain: and if nothing on the way is
			// spurned, what is not had of it is what is wanted.
			let (mut way, mut at) = (Vec::new(), *id);
			while !self.kept(&at) && !spurned.contains(&at) {
				let known = &self.known[&at];
				if known.body.is_none() {
					way.push(at);
				}
				at = known.header.before;
			}
			if self.kept(&at) {
				way.reverse();
				way.truncate(most);
				return way;
			}
		}
		Vec::new()
	}

	/// The headers whose transactions were taken and then forgotten,
	/// for not holding, since this was last asked: for whoever keeps
	/// what is taken, to keep those no longer. They are not always of
	/// the header that was last given transactions for: a block that
	/// waited may be found not to hold when its turn comes.
	pub fn forgotten(&mut self) -> Vec<Digest> {
		std::mem::take(&mut self.forgotten)
	}

	/// A block of `transactions` after the last block of the chain
	/// that is kept to, with the miner's bytes `aux`: all of it but
	/// its work. Its time is `time`, or the first that a header there
	/// may have, if that is later.
	pub fn build(
		&self,
		transactions: Vec<Transaction>,
		time: u64,
		aux: Digest,
	) -> Result<Block, Invalid> {
		let (before, height) = (self.best(), self.height() + 1);
		let mut outputs = self.outputs.clone();
		let done = outputs.apply(height, subsidy(height), [0; 32], &transactions);
		let done = done.map_err(Invalid::Refused)?;
		let header = Header {
			before,
			height,
			time: time.max(self.middle(&before) + 1),
			body: body_of(&done.logic.spends, &done.logic.makes),
			state: state_of(&outputs.root(), &self.names),
			statement: [0; 32],
			aux,
			mix: [0; 32],
			nonce: [0; 32],
		};
		Ok(Block {
			header,
			body: transactions,
		})
	}

	/// Does the work of `header`, whose header before is known, with
	/// each of `tries` nonces from the number `from` on: until one
	/// meets its target, which the header is then left with, and its
	/// mix. Whether one did is given.
	pub fn mine(&self, header: &mut Header, from: u64, tries: u64) -> bool {
		let Some(target) = self.target_after(&header.before) else {
			return false;
		};
		search(&self.network.work, &target, header, from, tries)
	}

	/// The network that the chain is of.
	pub fn network(&self) -> &Network {
		&self.network
	}
}

/// Does the work of `header`, as work of the kind `params` is done,
/// with each of `tries` nonces from the number `from` on: until one
/// meets `target`, which the header is then left with, and its mix.
/// Whether one did is given. It asks nothing of any chain, so that a
/// miner need not keep one from its other uses while it searches.
pub fn search(
	params: &Params,
	target: &Target,
	header: &mut Header,
	from: u64,
	tries: u64,
) -> bool {
	let on = header.work();
	for number in from..from.saturating_add(tries) {
		let mut nonce = [0; 32];
		nonce[..8].copy_from_slice(&number.to_le_bytes());
		let worked = work::work(params, header.height, &on, &nonce);
		if target.met(&worked.result) {
			(header.nonce, header.mix) = (nonce, worked.mix);
			return true;
		}
	}
	false
}

/// The tables that the chain is kept in. A header is under its height
/// and its id, so that they are read in the order of their heights,
/// each after the header before it; a block's transactions are under
/// the id.
const HEADERS_TABLE: &str = "headers";
const BODIES_TABLE: &str = "bodies";

/// What a header is under, in the store.
fn header_key(header: &Header) -> Vec<u8> {
	[&header.height.to_be_bytes()[..], &header.id()].concat()
}

/// Puts `header` in the store.
pub fn save_header(txn: &mut Txn, header: &Header) -> Result<(), Error> {
	txn.put(HEADERS_TABLE, &header_key(header), &header.to_bytes())
}

/// Puts `body` in the store, as the transactions of the block of the
/// header `id`.
pub fn save_body(txn: &mut Txn, id: &Digest, body: &[Transaction]) -> Result<(), Error> {
	save_encoded(txn, id, &body::encode(body))
}

/// Puts `bytes` in the store, as the transactions of the block of the
/// header `id`: which they are, as they are sent ([`crate::body`]).
pub fn save_encoded(txn: &mut Txn, id: &Digest, bytes: &[u8]) -> Result<(), Error> {
	txn.put(BODIES_TABLE, id, bytes)
}

/// Takes the transactions of the block of the header `id` out of the
/// store.
pub fn forget_body(txn: &mut Txn, id: &Digest) -> Result<(), Error> {
	txn.delete(BODIES_TABLE, id)?;
	Ok(())
}

/// A chain as it was read from a store.
pub struct Loaded {
	pub chain: Chain,
	/// How many headers were taken, and of how many of them the
	/// block's transactions.
	pub headers: usize,
	pub bodies: usize,
	/// How many headers were passed over: what is there and is no
	/// header, or is one of another network's chain.
	pub strays: usize,
	/// The headers whose transactions the store has, and which are not
	/// transactions, or do not hold: to be taken out of it.
	pub bad: Vec<Digest>,
}

/// The chain of `network` that the store has: its beginning alone, if
/// the store has none. The headers were held to the rules when they
/// were put there, and their work is not done again; the transactions
/// of each block are applied again, and so held to the rules again.
pub fn load(store: &Store, network: Network) -> Result<Loaded, Error> {
	let mut chain = Chain::new(network);
	let (mut taken, mut strays) = (Vec::new(), 0);
	store.table(HEADERS_TABLE)?.scan(b"", &mut |key, value| {
		let header = <&[u8; header::BYTES]>::try_from(value).map(Header::from_bytes);
		let header = header.ok().filter(|header| header_key(header) == key);
		match header.and_then(|header| chain.restore(&header).ok()) {
			Some(id) => taken.push(id),
			None => strays += 1,
		}
		true
	})?;
	let bodies = store.table(BODIES_TABLE)?;
	let mut bad = Vec::new();
	for id in &taken {
		let Some(bytes) = bodies.get(id)? else {
			continue;
		};
		let held = body::decode(&bytes).map(|body| chain.take_body(id, body));
		if !matches!(held, Some(Ok(_))) {
			bad.push(*id);
		}
	}
	// A block that waited and then did not hold is among the bad too.
	bad.extend(chain.forgotten());
	bad.sort();
	bad.dedup();
	let held = |id: &&Digest| chain.body(id).is_some();
	Ok(Loaded {
		headers: taken.len(),
		bodies: taken.iter().filter(held).count(),
		strays,
		bad,
		chain,
	})
}

#[cfg(test)]
mod test {
	use crate::chain::{
		AHEAD, Block, COIN, Chain, Invalid, Network, body_of, forget_body, load, save_body,
		save_header, state_of, subsidy,
	};
	use crate::hash::Digest;
	use crate::header::Header;
	use crate::logic::Refused;
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::signature::Secret;
	use crate::store::Store;
	use crate::target::{Schedule, Target, Work};
	use crate::testing::scratch;
	use crate::work::{Params, claimed};
	use std::collections::HashSet;
	use std::fs;
	use std::path::PathBuf;
	use std::sync::OnceLock;

	const BEGAN: u64 = 1_000_000;

	/// A network for the tests: work that is quick, and a target that
	/// one result in eight meets.
	fn network() -> Network {
		Network {
			began: BEGAN,
			named: [0xaa; 32],
			schedule: Schedule::main(Target::of_zeros(3), Target::MOST),
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
			},
		}
	}

	/// A key for the tests, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	/// An output of `amount` that is paid to the tests' key, with
	/// bytes that tell it from another.
	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// The transaction that takes what a block is given: `amount`.
	fn reward(amount: u64, memo: u8) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(amount, memo)],
		}
	}

	/// A transaction that spends the outputs of the tests' key at
	/// `spent`, each a position and an amount, and makes `outputs`:
	/// signed by the leaves from `leaf` on.
	fn spending(spent: &[(u64, u64)], outputs: Vec<Output>, leaf: u32) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|(position, amount)| (commitment(&public.hash(), *amount), *position))
			.collect();
		let id = Transaction::id_of(&named, &outputs);
		let input = |(at, (position, amount)): (usize, &(u64, u64))| Input {
			key: public,
			amount: *amount,
			position: *position,
			signature: key().sign(leaf + at as u32, &id),
		};
		Transaction {
			inputs: spent.iter().enumerate().map(input).collect(),
			outputs,
		}
	}

	/// The time that a block of the height `height` is to be at.
	fn due(height: u32) -> u64 {
		BEGAN + 600 * u64::from(height)
	}

	/// A block of `transactions` after the last of `chain`, on time,
	/// with its work done.
	fn mined(chain: &Chain, transactions: Vec<Transaction>) -> Block {
		let mut block = chain
			.build(transactions, due(chain.height() + 1), [0; 32])
			.unwrap();
		assert!(chain.mine(&mut block.header, 0, 10_000));
		block
	}

	/// Takes `block` into `chain`, at the time that it is due: whether
	/// the chain that is kept to is then another.
	fn taken(chain: &mut Chain, block: &Block) -> Result<bool, Invalid> {
		let id = chain.take_header(&block.header, block.header.time)?;
		chain.take_body(&id, block.body.clone())
	}

	/// Grows `chain` by a block of `transactions`: its id.
	fn grown(chain: &mut Chain, transactions: Vec<Transaction>) -> Digest {
		let block = mined(chain, transactions);
		assert_eq!(taken(chain, &block), Ok(true));
		block.header.id()
	}

	#[test]
	fn chain_given() {
		// What a block is given, by its height: to the last block of
		// each span, and 735,840,000 coins in all.
		let spans = [
			(1, 183_960, 1500),
			(183_961, 367_920, 500),
			(367_921, 52_927_920, 7),
		];
		let mut all = 0u128;
		for (first, last, coins) in spans {
			assert_eq!(
				(subsidy(first), subsidy(last)),
				(coins * COIN, coins * COIN)
			);
			all += u128::from(last - first + 1) * u128::from(coins);
		}
		assert_eq!(
			(subsidy(0), subsidy(52_927_921), subsidy(u32::MAX)),
			(0, 0, 0)
		);
		assert_eq!(all, 735_840_000);
	}

	#[test]
	fn chain_begins() {
		// A chain begins from its network's first header, which says
		// that nothing is spent or made and that there are no outputs.
		let network = network();
		let first = network.beginning();
		assert_eq!(
			(first.height, first.time, first.aux),
			(0, BEGAN, [0xaa; 32])
		);
		assert_eq!(first.body, body_of(&[0; 32], &[0; 32]));
		let chain = Chain::new(network);
		assert_eq!(first.state, state_of(&Outputs::new().root(), &chain.names));
		assert_eq!((chain.best(), chain.height()), (first.id(), 0));
		assert_eq!((chain.at(0), chain.at(1)), (Some(first.id()), None));
		assert_eq!(chain.header(&first.id()), Some(&first));
		assert_eq!(chain.body(&first.id()), Some(&[][..]));
		assert_eq!(chain.work(&first.id()), Some(Work::default()));
		assert_eq!(chain.target_after(&first.id()), Some(Target::of_zeros(3)));
		assert_eq!(chain.target_after(&[1; 32]), None);
		// Another network's is another header.
		let other = Network {
			named: [0xbb; 32],
			..network
		};
		assert_ne!(other.beginning().id(), first.id());
	}

	#[test]
	fn chain_grows() {
		// Three blocks: each takes what it is given, and the third
		// spends what the first made.
		let mut chain = Chain::new(network());
		let given = 1500 * COIN;
		let first = grown(&mut chain, vec![reward(given, 1)]);
		let second = grown(&mut chain, vec![reward(given, 2)]);
		assert_eq!(
			(chain.height(), chain.best(), chain.outputs().next()),
			(2, second, 2)
		);
		let spend = spending(
			&[(0, given)],
			vec![paid(1000 * COIN, 3), paid(400 * COIN, 4)],
			0,
		);
		// What the spend leaves is the block's to take, with what it
		// is given.
		let third = grown(
			&mut chain,
			vec![spend.clone(), reward(given + 100 * COIN, 5)],
		);
		assert_eq!(
			(chain.height(), chain.best(), chain.outputs().next()),
			(3, third, 5)
		);
		assert!(chain.outputs().record(0).is_none());
		assert_eq!(
			chain.outputs().record(2).map(|record| record.amount),
			Some(1000 * COIN)
		);
		assert_eq!(
			(chain.at(1), chain.at(3), chain.at(4)),
			(Some(first), Some(third), None)
		);
		assert_eq!(chain.body(&third).map(|body| body.len()), Some(2));
		assert_eq!(chain.body(&third).unwrap()[0], spend);
		// A header's block is said in it: what it does, and the state
		// that it leaves.
		let header = *chain.header(&third).unwrap();
		assert_eq!(
			(header.before, header.height, header.time),
			(second, 3, due(3))
		);
		assert_eq!(
			header.state,
			state_of(&chain.outputs().root(), &chain.names)
		);
		// Each block is as much work as its target says, on a chain
		// that is on time: and the chain's work is the sum.
		let one = Target::of_zeros(3).work();
		assert_eq!(chain.work(&first), Some(one));
		assert_eq!(chain.work(&third), Some(one.with(&one).with(&one)));
		// A block that was taken is taken again, with nothing done.
		let block = Block {
			header,
			body: chain.body(&third).unwrap().to_vec(),
		};
		assert_eq!(taken(&mut chain, &block), Ok(false));
		assert_eq!(chain.height(), 3);
	}

	#[test]
	fn chain_headers() {
		// Each rule that a header is held to.
		let mut chain = Chain::new(network());
		for memo in 1..=12 {
			grown(&mut chain, vec![reward(1500 * COIN, memo)]);
		}
		let block = mined(&chain, vec![reward(1500 * COIN, 13)]);
		let header = block.header;
		let now = header.time;
		// One whose header before is not known; one of another height.
		let mut tried = |change: &dyn Fn(&mut Header), mine: bool| {
			let mut other = header;
			change(&mut other);
			if mine {
				assert!(chain.mine(&mut other, 0, 10_000));
			}
			// One that is not taken is not kept, and one that is, once.
			let (before, new) = (chain.known.len(), !chain.known.contains_key(&other.id()));
			let taken = chain.take_header(&other, now);
			assert_eq!(
				chain.known.len(),
				before + usize::from(new && taken.is_ok())
			);
			taken.err()
		};
		assert_eq!(
			tried(&|header| header.before = [9; 32], false),
			Some(Invalid::Orphan)
		);
		assert_eq!(
			tried(&|header| header.height = 12, true),
			Some(Invalid::Height)
		);
		assert_eq!(
			tried(&|header| header.height = 14, true),
			Some(Invalid::Height)
		);
		// One whose time is not after the middle one of the eleven
		// before it, which is the sixth back: or is too far after now.
		assert_eq!(
			tried(&|header| header.time = due(7), true),
			Some(Invalid::Early)
		);
		assert_eq!(tried(&|header| header.time = due(7) + 1, true), None);
		assert_eq!(
			tried(&|header| header.time = now + AHEAD + 1, true),
			Some(Invalid::Late)
		);
		assert_eq!(tried(&|header| header.time = now + AHEAD, true), None);
		// One whose work does not meet its target, as it claims it.
		let network = network();
		let target = Target::of_zeros(3);
		let unmet = (0..=255u8).find(|byte| {
			let mut other = header;
			other.nonce = [*byte; 32];
			!target.met(&claimed(&other.work(), &other.nonce, &other.mix))
		});
		assert_eq!(
			tried(&|header| header.nonce = [unmet.unwrap(); 32], false),
			Some(Invalid::Target)
		);
		// One that claims a mix that would meet it, and is not what
		// the work comes to.
		let false_mix = (0..=255u8).find(|byte| {
			let mut other = header;
			other.mix = [*byte; 32];
			target.met(&claimed(&other.work(), &other.nonce, &other.mix))
				&& other.worked(&network.work).is_none()
		});
		assert_eq!(
			tried(&|header| header.mix = [false_mix.unwrap(); 32], false),
			Some(Invalid::Work)
		);
		// And the header as it was is taken: once, however often.
		assert_eq!(tried(&|_| {}, false), None);
		assert_eq!(tried(&|_| {}, false), None);
		assert_eq!(chain.take_header(&header, now), Ok(header.id()));
		// The first headers of a chain have fewer before them than
		// eleven: the middle one of as many as there are.
		let mut young = Chain::new(network);
		let first = young
			.build(vec![reward(1500 * COIN, 1)], 0, [0; 32])
			.unwrap();
		assert_eq!(first.header.time, BEGAN + 1);
		// A header of no header that is known has no work to do.
		let mut orphan = header;
		orphan.before = [9; 32];
		assert!(!young.mine(&mut orphan, 0, 10));
		// And one is not mined in no tries.
		let mut unmined = first.header;
		assert!(!young.mine(&mut unmined, 0, 0));
		let unworked = taken(&mut young, &first).err();
		assert!(matches!(unworked, Some(Invalid::Target | Invalid::Work)));
	}

	#[test]
	fn chain_bodies() {
		// Each rule that a block's transactions are held to: and one
		// that does not hold leaves all as it was, and is forgotten.
		let mut chain = Chain::new(network());
		let given = 1500 * COIN;
		grown(&mut chain, vec![reward(given, 1)]);
		let block = mined(&chain, vec![reward(given, 2)]);
		let id = block.header.id();
		assert_eq!(
			chain.take_body(&id, block.body.clone()),
			Err(Invalid::NoHeader)
		);
		assert_eq!(chain.take_header(&block.header, due(2)), Ok(id));
		let before = (chain.best(), chain.outputs().root(), chain.outputs().next());
		let mut refused = |body: Vec<Transaction>| {
			let refused = chain.take_body(&id, body).unwrap_err();
			assert_eq!(
				(chain.best(), chain.outputs().root(), chain.outputs().next()),
				before
			);
			assert!(chain.body(&id).is_none());
			refused
		};
		// Transactions that do not make what the header says.
		assert_eq!(refused(vec![reward(given, 3)]), Invalid::Body);
		assert_eq!(
			refused(vec![reward(given - 1, 2), reward(1, 2)]),
			Invalid::Body
		);
		// That make more than the block is given, or less.
		assert_eq!(
			refused(vec![reward(given + 1, 2)]),
			Invalid::Refused(Refused::Amounts)
		);
		assert_eq!(refused(Vec::new()), Invalid::Refused(Refused::Amounts));
		// That spend what is not there, or with a signature that is
		// none.
		let absent = spending(&[(7, given)], vec![paid(given, 9)], 0);
		assert_eq!(
			refused(vec![absent, reward(given, 2)]),
			Invalid::Refused(Refused::NotThere)
		);
		let mut unsigned = spending(&[(0, given)], vec![paid(given, 9)], 0);
		unsigned.inputs[0].signature.randomizer[0] ^= 1;
		assert_eq!(
			refused(vec![unsigned, reward(given, 2)]),
			Invalid::Refused(Refused::Unsigned)
		);
		// And the block's own are taken after all that.
		assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
		assert_eq!(chain.best(), id);

		// A header that says another state than its block leaves.
		let mut other = chain
			.build(vec![reward(given, 3)], due(3), [0; 32])
			.unwrap();
		other.header.state = [1; 32];
		assert!(chain.mine(&mut other.header, 0, 10_000));
		let root = chain.outputs().root();
		assert_eq!(taken(&mut chain, &other), Err(Invalid::State));
		assert_eq!(
			(chain.best(), chain.outputs().root(), chain.outputs().next()),
			(id, root, 2)
		);
		// A block that would be refused is not built.
		assert_eq!(
			chain
				.build(vec![reward(given + 1, 3)], due(3), [0; 32])
				.err(),
			Some(Invalid::Refused(Refused::Amounts))
		);
	}

	#[test]
	fn chain_parts() {
		// Two chains from one beginning: `ours` has a block, and
		// `theirs` two others.
		let given = 1500 * COIN;
		let (mut ours, mut theirs) = (Chain::new(network()), Chain::new(network()));
		let own = grown(&mut ours, vec![reward(given, 1)]);
		let first = mined(&theirs, vec![reward(given, 2)]);
		assert_eq!(taken(&mut theirs, &first), Ok(true));
		let spend = spending(&[(0, given)], vec![paid(given, 3)], 0);
		let second = mined(&theirs, vec![spend, reward(given, 4)]);
		assert_eq!(taken(&mut theirs, &second), Ok(true));
		let (first_id, second_id) = (first.header.id(), second.header.id());
		assert_ne!(first_id, own);

		// Their first block is as much work as ours, and no more: ours
		// is kept to.
		let own_root = ours.outputs().root();
		assert_eq!(taken(&mut ours, &first), Ok(false));
		assert_eq!((ours.best(), ours.outputs().root()), (own, own_root));
		// With their second, theirs is the more: ours is taken back,
		// and theirs applied.
		assert_eq!(taken(&mut ours, &second), Ok(true));
		assert_eq!((ours.best(), ours.height()), (second_id, 2));
		assert_eq!((ours.at(1), ours.at(2)), (Some(first_id), Some(second_id)));
		assert_eq!(ours.outputs().root(), theirs.outputs().root());
		assert_eq!(ours.outputs().next(), theirs.outputs().next());
		assert!(ours.body(&own).is_some() && !ours.kept(&own));

		// The same, with their blocks come in the other order: the
		// second waits for the first.
		let mut late = Chain::new(network());
		grown(&mut late, vec![reward(given, 1)]);
		for block in [&first, &second] {
			late.take_header(&block.header, due(2)).unwrap();
		}
		assert_eq!(late.take_body(&second_id, second.body.clone()), Ok(false));
		assert_eq!(late.best(), own);
		assert_eq!(late.take_body(&first_id, first.body.clone()), Ok(true));
		assert_eq!(
			(late.best(), late.outputs().root()),
			(second_id, theirs.outputs().root())
		);

		// And with a second block that does not hold: ours is taken
		// back, their first applied, their second refused, and all put
		// back as it was. The right transactions are then taken.
		let mut wary = Chain::new(network());
		grown(&mut wary, vec![reward(given, 1)]);
		assert_eq!(taken(&mut wary, &first), Ok(false));
		wary.take_header(&second.header, due(2)).unwrap();
		let wrong = vec![second.body[0].clone(), reward(given, 5)];
		assert_eq!(wary.take_body(&second_id, wrong), Err(Invalid::Body));
		assert_eq!(
			(wary.best(), wary.height(), wary.outputs().root()),
			(own, 1, own_root)
		);
		assert_eq!(wary.outputs().next(), 1);
		assert!(wary.outputs().record(0).is_some());
		assert_eq!(wary.take_body(&second_id, second.body.clone()), Ok(true));
		assert_eq!(
			(wary.best(), wary.outputs().root()),
			(second_id, theirs.outputs().root())
		);
	}

	#[test]
	fn chain_restored() {
		// A header that was kept is taken again with no work done: and
		// is still held to its place.
		let mut chain = Chain::new(network());
		grown(&mut chain, vec![reward(1500 * COIN, 1)]);
		let block = mined(&chain, vec![reward(1500 * COIN, 2)]);
		let mut unworked = block.header;
		unworked.mix = [0; 32];
		assert!(chain.take_header(&unworked, due(2)).is_err());
		assert_eq!(chain.restore(&unworked), Ok(unworked.id()));
		let orphan = Header {
			before: [9; 32],
			..unworked
		};
		assert_eq!(chain.restore(&orphan), Err(Invalid::Orphan));
		let high = Header {
			height: 5,
			..unworked
		};
		assert_eq!(chain.restore(&high), Err(Invalid::Height));
		let early = Header {
			time: BEGAN,
			..unworked
		};
		assert_eq!(chain.restore(&early), Err(Invalid::Early));
		// One that is restored far in the time to come is not late:
		// that was for when it was first taken.
		let late = Header {
			time: due(2) + 10 * AHEAD,
			..unworked
		};
		assert_eq!(chain.restore(&late), Ok(late.id()));
	}

	/// A store for the test `test`, new, and where it is.
	fn store(test: &str) -> (Store, PathBuf) {
		let dir = scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		(Store::open(&dir.join("store")).unwrap(), dir)
	}

	#[test]
	fn chain_kept() {
		// A chain is read from a store as it was put there: with a
		// branch that is not kept to, and blocks that wait.
		let given = 1500 * COIN;
		let (mut store, dir) = store("chain_kept");
		let empty = load(&store, network()).unwrap();
		assert_eq!((empty.headers, empty.bodies, empty.strays), (0, 0, 0));
		assert_eq!(empty.chain.best(), network().beginning().id());

		let (mut ours, mut theirs) = (Chain::new(network()), Chain::new(network()));
		let mut blocks = Vec::new();
		for memo in 1..=3 {
			blocks.push(mined(&ours, vec![reward(given, memo)]));
			assert_eq!(taken(&mut ours, &blocks[memo as usize - 1]), Ok(true));
		}
		let spend = spending(&[(1, given)], vec![paid(given, 9)], 0);
		blocks.push(mined(&ours, vec![spend, reward(given, 4)]));
		assert_eq!(taken(&mut ours, &blocks[3]), Ok(true));
		// Another branch, of less work: and of its second block, the
		// header alone.
		let other = [mined(&theirs, vec![reward(given, 7)]), {
			let first = mined(&theirs, vec![reward(given, 7)]);
			taken(&mut theirs, &first).unwrap();
			mined(&theirs, vec![reward(given, 8)])
		}];
		assert_eq!(taken(&mut ours, &other[0]), Ok(false));
		ours.take_header(&other[1].header, due(2)).unwrap();

		let mut txn = store.begin();
		for block in blocks.iter().chain(&other) {
			save_header(&mut txn, &block.header).unwrap();
		}
		for block in blocks.iter().chain(&other[..1]) {
			save_body(&mut txn, &block.header.id(), &block.body).unwrap();
		}
		txn.commit().unwrap();
		drop(store);
		let mut store = Store::open(&dir.join("store")).unwrap();
		let loaded = load(&store, network()).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (6, 5, 0));
		assert!(loaded.bad.is_empty());
		let chain = loaded.chain;
		assert_eq!((chain.best(), chain.height()), (ours.best(), 4));
		assert_eq!(chain.outputs().root(), ours.outputs().root());
		assert_eq!(chain.outputs().next(), ours.outputs().next());
		assert_eq!(chain.work(&chain.best()), ours.work(&ours.best()));
		assert!(chain.body(&other[0].header.id()).is_some());
		assert!(chain.header(&other[1].header.id()).is_some());

		// What is there and is no header is passed over, as is a
		// header that is under another key than its own, and one of
		// another network's chain: which is all of them, to a node of
		// another network.
		let mut txn = store.begin();
		txn.put(super::HEADERS_TABLE, b"what", b"is this").unwrap();
		txn.put(super::HEADERS_TABLE, &[0; 36], &blocks[0].header.to_bytes())
			.unwrap();
		// Transactions that are none, and some that are not the
		// block's: and with the fourth block's gone, the chain is as
		// far as the third.
		txn.put(super::BODIES_TABLE, &blocks[3].header.id(), b"not a body")
			.unwrap();
		save_body(&mut txn, &other[0].header.id(), &[reward(given, 5)]).unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, network()).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (6, 3, 2));
		let mut bad = [blocks[3].header.id(), other[0].header.id()];
		bad.sort();
		assert_eq!(loaded.bad, bad);
		assert_eq!(
			(loaded.chain.height(), loaded.chain.best()),
			(3, blocks[2].header.id())
		);
		let elsewhere = Network {
			named: [1; 32],
			..network()
		};
		let loaded = load(&store, elsewhere).unwrap();
		assert_eq!(
			(loaded.headers, loaded.strays, loaded.chain.height()),
			(0, 8, 0)
		);
		// What is bad is taken out, and is then bad no longer.
		let mut txn = store.begin();
		for id in &bad {
			forget_body(&mut txn, id).unwrap();
		}
		txn.commit().unwrap();
		let loaded = load(&store, network()).unwrap();
		assert!(loaded.bad.is_empty());
		assert_eq!((loaded.bodies, loaded.chain.height()), (3, 3));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_wanted() {
		// The blocks that are wanted: those on the way to the header
		// of the most work, whose transactions are not had.
		let given = 1500 * COIN;
		let (mut ours, mut theirs) = (Chain::new(network()), Chain::new(network()));
		let none = HashSet::new();
		assert!(ours.wanted(4, &none).is_empty());
		grown(&mut ours, vec![reward(given, 1)]);
		let blocks: Vec<Block> = (2..=5)
			.map(|memo| {
				let block = mined(&theirs, vec![reward(given, memo)]);
				taken(&mut theirs, &block).unwrap();
				block
			})
			.collect();
		let ids: Vec<Digest> = blocks.iter().map(|block| block.header.id()).collect();
		// A header of no more work than the chain is not wanted.
		ours.take_header(&blocks[0].header, due(4)).unwrap();
		assert!(ours.wanted(4, &none).is_empty());
		for block in &blocks[1..] {
			ours.take_header(&block.header, due(4)).unwrap();
		}
		assert_eq!(ours.wanted(8, &none), ids);
		assert_eq!(ours.wanted(2, &none), ids[..2]);
		// What is had is wanted no longer.
		assert_eq!(ours.take_body(&ids[1], blocks[1].body.clone()), Ok(false));
		assert_eq!(ours.wanted(8, &none), [ids[0], ids[2], ids[3]]);
		// With a header spurned, what is after it leads nowhere: and
		// the next best is wanted, if it is more work than the chain.
		let last = HashSet::from([ids[3]]);
		assert_eq!(ours.wanted(8, &last), [ids[0], ids[2]]);
		let second = HashSet::from([ids[1]]);
		assert!(ours.wanted(8, &second).is_empty());
		let first = HashSet::from([ids[0]]);
		assert!(ours.wanted(8, &first).is_empty());
	}

	#[test]
	fn chain_forgotten() {
		// A block that waited, and does not hold when its turn comes,
		// is told of: though the transactions that were given last
		// were another block's.
		let given = 1500 * COIN;
		let (mut ours, mut theirs) = (Chain::new(network()), Chain::new(network()));
		grown(&mut ours, vec![reward(given, 1)]);
		let first = mined(&theirs, vec![reward(given, 2)]);
		taken(&mut theirs, &first).unwrap();
		let second = mined(&theirs, vec![reward(given, 3)]);
		for block in [&first, &second] {
			ours.take_header(&block.header, due(2)).unwrap();
		}
		assert!(ours.forgotten().is_empty());
		// The second waits, with transactions that are not its own.
		assert_eq!(
			ours.take_body(&second.header.id(), vec![reward(given, 4)]),
			Ok(false)
		);
		assert_eq!(
			ours.take_body(&first.header.id(), first.body.clone()),
			Err(Invalid::Body)
		);
		assert_eq!(ours.forgotten(), [second.header.id()]);
		assert!(ours.forgotten().is_empty());
		assert_eq!(ours.height(), 1);
	}
}
