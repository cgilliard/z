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

use crate::auxiliary::{self, Leaves};
use crate::backend::Backend;
use crate::body::{self, Body};
use crate::consensus;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::{self, Header};
use crate::logic::Refused;
use crate::name;
use crate::names::{self, Names};
use crate::outputs::{Outputs, Record, Under};
use crate::pagestate::State;
use crate::payment::Transaction;
use crate::reach::Reach;
use crate::store::{Snapshot, Store, Txn};
use crate::target::{Schedule, Target, Work};
use crate::tree::{HEIGHT_MOST, Tree};
use crate::work::{self, Params};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex, PoisonError};

/// How many seconds after now a header's time may be.
pub const AHEAD: u64 = 2 * 3600;

/// Of how many headers before it a header's time is to be after the
/// middle one.
pub const MEDIAN: usize = 11;

/// How far under the base a header of the chain that is kept to is
/// when it is settled ([`Chain::settle`]): more than the headers before
/// one that its time is held to, so that a header that comes after any
/// that the chain can be taken back to is held to its rules by what is
/// in mind.
pub const SETTLED_UNDER: u32 = 32;

/// How many headers under the last one of the chain are in mind at
/// the least, however few blocks the chain takes back: a week of
/// them, which is more than whoever goes by the last headers looks
/// at, as the votes that are counted over them do
/// ([`crate::consensus`]).
pub const LIVE: u32 = UNDO as u32;

/// How many times less work than a header after the best one a header
/// is to be, of a chain of no more work than is known, not to be taken
/// as it comes ([`Chain::light`]).
pub const LIGHT: u32 = 4;

/// A coin, in the units that amounts are in.
pub const COIN: u64 = 10_000_000_000;

/// How many blocks each of the first two spans of what is given is:
/// three and a half years.
const SPAN: u32 = 183_960;

/// The greatest height that a block may have.
pub const HIGHEST: u32 = (1 << 31) - 1;

/// What a block is given beside what its transactions leave, by its
/// height: each a least height, a greatest, and the amount. 1,500
/// coins for each of the first span of blocks, 500 for each of the
/// second, 7 for each of a thousand years of blocks after that, and
/// then nothing.
pub const GIVEN: [(u32, u32, u64); 4] = [
	(1, SPAN, 1500 * COIN),
	(SPAN + 1, 2 * SPAN, 500 * COIN),
	(2 * SPAN + 1, 2 * SPAN + 52_560_000, 7 * COIN),
	(2 * SPAN + 52_560_001, HIGHEST, 0),
];

/// What the blocks up to the height `height` were given in all
/// ([`GIVEN`]): which is what every output that is not spent comes to,
/// as nothing else makes coins, and nothing but spending ends them.
pub fn issued(height: u32) -> u128 {
	let span = |&(first, last, amount): &(u32, u32, u64)| {
		let blocks = height.min(last).saturating_sub(first.saturating_sub(1));
		u128::from(blocks) * u128::from(amount)
	};
	GIVEN.iter().map(span).sum()
}

/// What a block of the height `height` is given ([`GIVEN`]). The
/// beginning is given nothing.
pub fn subsidy(height: u32) -> u64 {
	let within = |span: &&(u32, u32, u64)| span.0 <= height && height <= span.1;
	GIVEN.iter().find(within).map_or(0, |span| span.2)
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

/// How far the chain has come with the block of `header` in, when the
/// outputs after it are `outputs` and the root of the names is
/// `names`: which the header is to state ([`crate::reach`]).
pub fn reached(header: &Header, outputs: &Outputs, names: &Digest) -> Reach {
	Reach {
		height: header.height,
		next: outputs.next(),
		outputs: outputs.root(),
		names: *names,
		tip: header.before,
	}
}

/// Applies the block of the header `header`, whose body is `body`, to
/// `outputs` and `names`, which are the state after the block before
/// it: and gives what takes it back. If it does not hold, they are as
/// they were. That it spends and makes what its header says is seen
/// before anything is done, and that the state after it is what the
/// header says, after.
fn apply_body(
	outputs: &mut Outputs,
	names: &mut Names,
	header: &Header,
	body: &Body,
) -> Result<Undo, Invalid> {
	let (spends, makes) = body.hashes();
	if body_of(&spends, &makes) != header.body {
		return Err(Invalid::Body);
	}
	// As they were, to be had again if it does not hold: what was in
	// mind, and when each was put, and nothing that it touched. (Taking
	// it back by what it did would leave in mind, under a change that is
	// never kept, what it read to do it: and whoever makes blocks would
	// wait for that to be kept, for ever. A copy shares all with them,
	// and the block is applied to a copy of its own as it is.)
	let before = (outputs.clone(), names.clone());
	// What takes it back: each output that it spends, and what the
	// names have where it puts a record.
	let next = outputs.next();
	let (taken, named) = outputs
		.apply_body(names, header.height, body)
		.map_err(Invalid::Refused)?;
	let root = names.root();
	let said = [
		(
			state_of(&outputs.root(), &root),
			header.state,
			Invalid::State,
		),
		(
			reached(header, outputs, &root).hash(),
			header.statement,
			Invalid::Statement,
		),
	];
	for (is, to_be, invalid) in said {
		if is != to_be {
			(*outputs, *names) = before;
			return Err(invalid);
		}
	}
	Ok((taken, next, named))
}

/// A network: what its chain begins from, and what it goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
	/// The outputs that the chain begins with, by their root and the next
	/// position: none, as of the main network, whose chain begins with
	/// none. (A network of tests may begin with many: [`crate::fill`].)
	pub start: Option<(Digest, u64)>,
	/// The time of the beginning.
	pub began: u64,
	/// What the first header holds for its miner's bytes: which is
	/// what tells one network from another.
	pub named: Digest,
	/// What the first header holds for its nonce: what it commits to,
	/// that nobody could have known before the network began
	/// ([`crate::genesis::NONCE`]).
	pub nonce: Digest,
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
	/// One whose header states another reach of the chain than the
	/// chain has with it.
	Statement,
	/// One that a rule of what a block may do refuses.
	Refused(Refused),
	/// A block whose proof is none, or is not a proof of it.
	Proof,
	/// Bytes that are no block.
	Malformed,
	/// A body of more bytes than a body may be ([`body::MOST`]): which
	/// no node would read as one, wherever it came from.
	Large,
	/// A chain that is asked to begin from a block that it may not
	/// begin from, having blocks ([`Chain::begins_at`]).
	Begun,
	/// A header that holds, and is not taken: of a chain of no more
	/// work than is known, and itself of far less work than a header
	/// after the best one is ([`Chain::light`]). It is for whoever
	/// gives it to show that its chain is the greater, before any of
	/// that chain is kept ([`Weighed`]).
	Light,
}

/// A header that was taken.
struct Known {
	header: Header,
	/// The work of its chain, from the beginning to it.
	sum: Work,
	/// Its block's body, if it is in mind: which is applied when the
	/// block is, and not before.
	body: Option<Body>,
	/// The block's proof, as it came with them: and whether it was
	/// checked, which it is once and not again. And whether it was
	/// found to hold, where it is checked apart, before the block is
	/// applied: the block is then given to others ([`Chain::proven`]).
	proof: Vec<u8>,
	checked: bool,
	proven: bool,
	/// Whether the block is in the store: it is then read from there
	/// when it is wanted, and need not be in mind.
	kept: bool,
}

impl Known {
	/// Whether the block's transactions are had: in mind, or in the
	/// store.
	fn had(&self) -> bool {
		self.body.is_some() || self.kept
	}
}

/// The blocks that are not in mind: as a store has them.
pub trait Blocks: Send + Sync {
	/// The block of the header `id`, as it was kept ([`body::pack`]).
	fn block(&self, id: &Digest) -> Option<Vec<u8>>;
	/// Whether there is one.
	fn has(&self, id: &Digest) -> bool;
	/// The header of the chain that was kept to at the height `height`,
	/// as it was settled there ([`Chain::settle`]): its id, and the
	/// work of the chain up to it. None, where nothing is settled.
	fn settled(&self, _height: u32) -> Option<(Digest, Work)> {
		None
	}
	/// The header of the id `id`, at the height `height`, if it was
	/// kept.
	fn header(&self, _height: u32, _id: &Digest) -> Option<Header> {
		None
	}
	/// The settled headers from the height `from` on, one after
	/// another, `most` of them at the most: read together, which is
	/// less than reading each.
	fn headers(&self, _from: u32, _most: usize) -> Vec<Header> {
		Vec::new()
	}
	/// The leaves that its header's miner's bytes are the root of, if
	/// they were kept ([`crate::auxiliary`]).
	fn leaves(&self, id: &Digest) -> Option<Leaves>;
	/// The consensus file of the hash `hash`, if it was kept, and
	/// whether it was ([`crate::consensus`]).
	fn consensus_file(&self, hash: &Digest) -> Option<Vec<u8>>;
	fn has_consensus_file(&self, hash: &Digest) -> bool;
}

/// Whoever makes the proofs of blocks, and checks them: each for the
/// block of `body` at the height `height`, after the header `before`,
/// when the outputs before it are `outputs`. A proof is bytes to the
/// chain, and what they are is for this to say ([`crate::chained`]).
pub trait Proofs: Send + Sync {
	/// The proof of the block of `body` after the header `before`,
	/// when the outputs and the names before it are `outputs` and
	/// `names`: none, if the block is one that has none. `was` is the
	/// proof that the block of `before` has, if it has one: as a proof
	/// of a chain is made from the proof of the chain before.
	fn make(
		&self,
		outputs: &Outputs,
		names: &Names,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>>;
	/// Makes ready what proofs are made and checked by, if that takes
	/// a while and is not yet done: so that the first proof does not
	/// wait for it.
	fn ready(&self) {}
	/// How many of `pooled`, from the first, a block after the header
	/// `before` is to have, for its proof to be made of no more than
	/// `most` leaves: when `last` comes after them in it, if anything
	/// does. The first is counted though it is more than that by
	/// itself. Nothing, if it is not known before the proof is made:
	/// whoever fills a block then goes by something else. It is for
	/// whoever mines, to choose how long a block's proof is to take:
	/// and no rule of what a block may be.
	fn room(
		&self,
		_outputs: &Outputs,
		_names: &Names,
		_before: &Header,
		_pooled: &[Transaction],
		_last: Option<&Transaction>,
		_most: usize,
	) -> Option<usize> {
		None
	}
	/// The leaves that the proof of the block of `body` after the
	/// header `before` would be of, in their order: each by which of
	/// the sizes that a leaf may be of it is. None, if there is no
	/// telling: or no such block. It is for whoever mines, to know
	/// what one thing more in a block would cost.
	fn plan(
		&self,
		_outputs: &Outputs,
		_names: &Names,
		_before: &Header,
		_body: &[Transaction],
	) -> Option<Vec<usize>> {
		None
	}
	/// Whether `proof` is one, of the block of the header `header`,
	/// whose body is `body`.
	fn check(
		&self,
		outputs: &Outputs,
		before: &Header,
		header: &Header,
		body: &Body,
		proof: &[u8],
	) -> bool;
	/// Whether a proof is checked by the header and the proof alone,
	/// with nothing of the chain as it is ([`Proofs::verify`]). Where
	/// it is, whoever takes a block may check its proof before the
	/// chain has it, with no other kept waiting on the chain the
	/// while ([`Chain::defer_proofs`]).
	fn apart(&self) -> bool {
		false
	}
	/// Whether `proof` is one, of the block of the header `header`:
	/// by those two alone, if proofs are checked so.
	fn verify(&self, _header: &Header, _proof: &[u8]) -> Option<bool> {
		None
	}
}

/// The chain at its last block, copied out: all that making the block
/// after it wants, so that one is made with the chain let go. A copy
/// of the outputs and of the names is of what is in mind and no more,
/// which is little where the rest is under ([`Outputs`]).
#[derive(Clone)]
pub struct Tip {
	network: Network,
	id: Digest,
	header: Header,
	/// The middle one of the times of the last headers: after which
	/// the time of the next is to be.
	middle: u64,
	outputs: Outputs,
	names: Names,
	proofs: Option<Arc<dyn Proofs>>,
	/// How many times the chain's state had changed when this was
	/// copied, and how many times it had been set over a store: by
	/// which the chain knows whether its state is still this one.
	seq: u64,
	rebased: u64,
}

/// A block applied ahead of the chain: to a copy of the state as it
/// was after the block before it ([`Tip::ahead`]), with the chain let
/// go. It is all that the chain's applying the block would come to:
/// the state after, what takes the block back, and what is to be
/// kept of the change. The chain takes it for its own when it comes
/// to the block, if its state is still the one that was copied
/// ([`Chain::ahead`]).
pub struct Ahead {
	id: Digest,
	before: Digest,
	seq: u64,
	rebased: u64,
	outputs: Outputs,
	names: Names,
	undo: Undo,
	pieces: Pieces,
}

/// What of the state is other than it was after a change, as it is
/// kept ([`Change`]): the outputs and the names. The hashes of their
/// trees are made again by whoever keeps them ([`crate::pagestate`]).
struct Pieces {
	records: Vec<(u64, Option<Record>)>,
	named: Named,
}

impl Pieces {
	/// Those of the state `outputs` and `names`, in which the
	/// outputs at `positions` and the names at `places` may be other
	/// than they were.
	fn of(outputs: &Outputs, names: &Names, positions: &[u64], places: &[u128]) -> Self {
		let named: Named = places
			.iter()
			.map(|place| (*place, names.at(*place)))
			.collect();
		let record = |position: &u64| (*position, outputs.record(*position));
		Self {
			records: positions.iter().map(record).collect(),
			named,
		}
	}
}

impl Tip {
	/// Applies the block of the header `header`, whose transactions
	/// are `body`, to a copy of the state: if it is the block after
	/// this one, and holds. It is for a block whose proof was
	/// checked, and the signatures of its transactions, by whoever
	/// asks: they are not checked here, as they are not by the chain
	/// for such a block. Going through the tree for a full block is
	/// long, and this is how it is done with the chain let go.
	///
	/// Nothing, of a block that does not hold: the chain finds that
	/// for itself, and says why.
	pub fn ahead(&self, header: &Header, body: &Body) -> Option<Ahead> {
		if header.before != self.id || header.height != self.header.height + 1 {
			return None;
		}
		let (mut outputs, mut names) = (self.outputs.clone(), self.names.clone());
		outputs.stamp(self.seq + 1);
		names.stamp(self.seq + 1);
		let (taken, next, named) = apply_body(&mut outputs, &mut names, header, body).ok()?;
		let spent = taken.iter().map(|(position, _)| *position);
		let positions: Vec<u64> = spent.chain(next..outputs.next()).collect();
		let places: Vec<u128> = named.iter().map(|(place, _)| *place).collect();
		let pieces = Pieces::of(&outputs, &names, &positions, &places);
		Some(Ahead {
			id: header.id(),
			before: self.id,
			seq: self.seq,
			rebased: self.rebased,
			outputs,
			names,
			undo: (taken, next, named),
			pieces,
		})
	}

	/// The id of the last block, its header, and its height.
	pub fn best(&self) -> Digest {
		self.id
	}

	/// The earliest time that a header after the last may have: after the
	/// middle one of the times of the last headers.
	#[cfg(any(test, feature = "dev"))]
	pub fn earliest(&self) -> u64 {
		self.middle + 1
	}

	pub fn last(&self) -> &Header {
		&self.header
	}

	pub fn height(&self) -> u32 {
		self.header.height
	}

	/// The outputs and the names after the last block.
	pub fn outputs(&self) -> &Outputs {
		&self.outputs
	}

	pub fn names(&self) -> &Names {
		&self.names
	}

	pub fn proofs(&self) -> Option<Arc<dyn Proofs>> {
		self.proofs.clone()
	}

	/// What the work of the chain goes by, and the target of a header
	/// after the last.
	pub fn work(&self) -> Params {
		self.network.work
	}

	pub fn target(&self) -> Target {
		let (network, last) = (&self.network, &self.header);
		network
			.schedule
			.after(network.began, last.height, last.time)
	}

	/// A block of `transactions` after the last block, with the
	/// miner's bytes `aux`: all of it but its work. Its time is
	/// `time`, or the first that a header there may have, if that is
	/// later.
	pub fn build(
		&self,
		transactions: Vec<Transaction>,
		time: u64,
		aux: Digest,
	) -> Result<Block, Invalid> {
		self.build_as(transactions, time, aux, false)
	}

	/// The same, of transactions whose signatures were checked
	/// already: as those of a pool were, when it took them.
	pub fn build_signed(
		&self,
		transactions: Vec<Transaction>,
		time: u64,
		aux: Digest,
	) -> Result<Block, Invalid> {
		self.build_as(transactions, time, aux, true)
	}

	fn build_as(
		&self,
		transactions: Vec<Transaction>,
		time: u64,
		aux: Digest,
		signed: bool,
	) -> Result<Block, Invalid> {
		if Body::of(&transactions).len() > body::MOST {
			return Err(Invalid::Large);
		}
		let (before, height) = (self.id, self.header.height + 1);
		let (mut outputs, mut names) = (self.outputs.clone(), self.names.clone());
		let given = subsidy(height);
		let done = match signed {
			true => outputs.apply_signed(&mut names, height, given, [0; 32], &transactions),
			false => outputs.apply_with(&mut names, height, given, [0; 32], &transactions),
		};
		let done = done.map_err(Invalid::Refused)?;
		let named = names.root();
		let header = Header {
			before,
			height,
			time: time.max(self.middle + 1),
			body: body_of(&done.logic.spends, &done.logic.makes),
			state: state_of(&outputs.root(), &named),
			statement: [0; 32],
			aux,
			mix: [0; 32],
			nonce: [0; 32],
		};
		let mut header = header;
		header.statement = reached(&header, &outputs, &named).hash();
		Ok(Block {
			header,
			body: transactions,
		})
	}
}

/// The headers of a chain that are settled by now, each with its
/// height, its id and the work of the chain up to it; and the heights
/// from which, and up to which, what the store has as settled is to
/// be there no longer ([`Change::settled`], [`Change::unsettled`]).
pub type Settled = (Vec<Entry>, (u32, u32));

/// A settled header: its height, its id, and the work of the chain up
/// to it.
pub type Entry = (u32, Digest, Work);

/// How far a chain of headers that are not taken has been gone
/// through, by whoever is given them one after another: the last of
/// them, with its id, the times of the last eleven, and the work of
/// the chain up to it ([`Chain::weighs`], [`Chain::weigh`]). It is all
/// that is in mind of such a chain, however long it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Weighed {
	last: Header,
	id: Digest,
	times: Vec<u64>,
	sum: Work,
}

impl Weighed {
	/// The id of the last header, which the next is to come after.
	pub fn id(&self) -> Digest {
		self.id
	}

	/// Its height.
	pub fn height(&self) -> u32 {
		self.last.height
	}

	/// The work of the chain up to it.
	pub fn work(&self) -> Work {
		self.sum
	}
}

/// How many outputs, names and hashes of their trees the chain has in
/// mind, that what keeps the state has not yet, before it stops applying
/// blocks that waited together ([`Chain::go_on`]): some two full blocks'
/// worth. A block by itself is applied whatever is in mind.
const MIND_MOST: usize = 1_000_000;

/// And how many it has in mind before it applies no block at all, though
/// one came by itself, until what keeps the state has caught up: twice
/// as many. Where the state is slow to be kept, as on a slow disk, each
/// block would else leave what it changed in mind after the one before
/// it, with no end to it.
const MIND_STOP: usize = 2 * MIND_MOST;

/// A block that waits for its proof to be checked: its header's id,
/// its header, its transactions, and its proof.
pub type Unverified = (Digest, Header, Body, Vec<u8>);

/// The outputs and the names as they are after the chain's last
/// block, with what takes back each block after some block of it:
/// copied out, to come to the outputs and the names as they were
/// after that block with the chain let go.
pub struct Unwound {
	outputs: Outputs,
	names: Names,
	after: Vec<Applied>,
}

impl Unwound {
	/// The outputs and the names as they were after that block: each
	/// block after it taken back, the last first.
	pub fn view(mut self) -> (Outputs, Names) {
		for applied in self.after.iter().rev() {
			let taken = spent_by(&self.outputs, &applied.taken);
			self.outputs.undo(&taken, applied.next);
			self.names.undo(&applied.named);
		}
		(self.outputs, self.names)
	}
}

/// What the block `taken` is of spent, each output with its position:
/// those that are not here read from where `outputs` are kept, which
/// keeps what a block that can be taken back spent ([`Outputs::taken`]).
fn spent_by(outputs: &Outputs, taken: &[(u64, Option<Record>)]) -> Vec<(u64, Record)> {
	// Those that are not here are read ahead, all together.
	let unkept: Vec<u64> = (taken.iter())
		.filter(|(_, record)| record.is_none())
		.map(|(position, _)| *position)
		.collect();
	let mut read = outputs.taken_all(&unkept).into_iter();
	let record = |(position, record): &(u64, Option<Record>)| {
		let record = record.or_else(|| read.next().flatten());
		let record = record.expect("what a block that can be taken back spent is kept");
		(*position, record)
	};
	taken.iter().map(record).collect()
}

/// As much of the chain as a wallet goes by, to come to where the
/// chain is: copied out, so that the wallet follows with the chain let
/// go. The ids of the blocks of the chain from some height on; where
/// each block is to be had from, of those that the wallet has not
/// gone through; and the outputs and the names as they are, which a
/// copy of is little ([`Outputs`]).
pub struct Seen {
	best: Digest,
	height: u32,
	/// The height of the first block that is here, and each from it:
	/// its id, the next position as it was before it, and its block.
	first: u32,
	blocks: Vec<(Digest, Option<u64>, Option<Held>)>,
	outputs: Outputs,
	names: Names,
}

impl Seen {
	pub fn best(&self) -> Digest {
		self.best
	}

	pub fn height(&self) -> u32 {
		self.height
	}

	fn block(&self, height: u32) -> Option<&(Digest, Option<u64>, Option<Held>)> {
		self.blocks.get(height.checked_sub(self.first)? as usize)
	}

	/// The id of the block of the chain at the height `height`, if
	/// that is one of those that are here.
	pub fn at(&self, height: u32) -> Option<Digest> {
		self.block(height).map(|(id, ..)| *id)
	}

	/// The next position as it was before the block at `height`.
	pub fn next_before(&self, height: u32) -> Option<u64> {
		self.block(height).and_then(|(_, next, _)| *next)
	}

	/// The body of the block of the header `id`: read from where the
	/// block is, which waits on nothing of the chain.
	pub fn body(&self, id: &Digest) -> Option<Body> {
		let (_, _, held) = self.blocks.iter().find(|(of, ..)| of == id)?;
		let (body, _) = match held.as_ref()? {
			Held::Bytes(bytes) => body::unpack(bytes)?,
			Held::Kept(blocks) => body::unpack(&blocks.block(id)?)?,
		};
		Some(body)
	}

	pub fn outputs(&self) -> &Outputs {
		&self.outputs
	}

	pub fn names(&self) -> &Names {
		&self.names
	}
}

/// The most headers whose work, done before they are given to the
/// chain, is kept for when they are.
const WORKED_MOST: usize = 1024;

/// Where the block of a header is to be had from, as it is sent and
/// kept: its bytes, made of what is in mind, or what reads them from
/// where they are kept, which waits on nothing of the chain.
pub enum Held {
	Bytes(Vec<u8>),
	Kept(Arc<dyn Blocks>),
}

/// What the names had at each place that a block put a record at,
/// before it: by which the block is taken back.
pub type Named = Vec<(u128, Option<name::Record>)>;

/// What a state is set over: where the outputs are read from that
/// are not in mind, and the names, and the number of the last change
/// that it has all up to.
type Over = (Arc<dyn Under>, Arc<dyn names::Under>, u64);

/// What takes a block back: the outputs that it spent, the next
/// position before it, and what the names had before it.
pub type Undo = (Vec<(u64, Record)>, u64, Named);

/// A block that is applied, and what takes it back: the outputs that
/// it spent, the next position as it was before it, and what the
/// names had where it put a record. An output that it spent is here,
/// or, of a block that was applied before the chain was read, is read
/// where the state is kept when it is wanted ([`spent_by`]): so that a
/// chain is read without every output that the last blocks spent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Applied {
	id: Digest,
	taken: Vec<(u64, Option<Record>)>,
	next: u64,
	named: Named,
}

/// What became of the state when the chain went from one block to
/// another: a block applied, a block taken back, or the chain begun
/// from a block by its proof. It is what whoever keeps the state
/// writes, so that what is kept is the state after some block, whole,
/// and is read when a node starts in the stead of every block being
/// applied again ([`crate::kept`], [`load`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
	/// Which change of this chain's it is, the first being one: each
	/// is one more than the last.
	pub seq: u64,
	/// The block that the state was after, and the block that it is
	/// after now, with that block's height.
	pub from: Digest,
	pub to: Digest,
	pub height: u32,
	/// The next position, after.
	pub next: u64,
	/// Whether the state is begun anew: nothing that was kept of it
	/// before is of the state after. All of it is here: or with
	/// `staged`, none of it, the state after being what was kept
	/// piece by piece as it came ([`crate::pagereceive`]), which is the
	/// state from now.
	pub anew: bool,
	pub staged: bool,
	/// Each position whose output is another than it was: and the
	/// output that is there now, if one is. Of a block applied, those
	/// that it spent, which have none, and those that it made.
	pub records: Vec<(u64, Option<Record>)>,
	/// Each place of the names whose record is another than it was,
	/// and the record that is there now, if one is.
	pub named: Named,
	/// The headers of the chain that are settled by now, and were not
	/// told of as that before ([`Chain::settle`]): the height of each,
	/// its id, and the work of the chain up to it. They are to be kept
	/// by their heights before the state is, and are then read from
	/// where they are kept, and are in mind no longer.
	pub settled: Vec<(u32, Digest, Work)>,
	/// The heights from which, and up to which, what was kept as
	/// settled is to be kept no longer: of another chain than the
	/// node's, which it left under them. None, where the two are the
	/// same.
	pub unsettled: (u32, u32),
	/// What takes the block `to` back, if it was applied: the outputs
	/// that it spent, the next position before it, and what the names
	/// had before it. With none, the block after `to` was taken back,
	/// and what took it back is kept no longer.
	pub undo: Option<Undo>,
}

/// The chain.
pub struct Chain {
	network: Network,
	known: HashMap<Digest, Known>,
	/// The headers that are known, by the work of the chain of each:
	/// so that those of more work than the chain that is kept to are
	/// found without going over all that are known ([`Chain::heavier`]).
	sums: BTreeSet<(Work, Reverse<Digest>)>,
	/// The headers that are known after each.
	after: HashMap<Digest, Vec<Digest>>,
	/// The headers of the chain that is kept to, from the floor to the
	/// base: which is the lowest block that the chain can be taken
	/// back to. What the blocks up to it did is kept no longer, or
	/// never was, if the node began from a proof after them
	/// ([`Chain::begin_at`]).
	below: Vec<Digest>,
	/// The height of the lowest header of the chain that is kept to
	/// that is in mind. Those under it are settled: they are in the
	/// store by their heights, and are read from there when they are
	/// wanted, which is seldom ([`Chain::settle`]). So a node has in
	/// mind the headers that it may yet leave, and those after them,
	/// and not every header that there ever was.
	floor: u32,
	/// The settled headers that a header in mind comes after, which
	/// is of another chain than the one that is kept to: each with its
	/// height. Whoever goes back from such a header comes to the chain
	/// there.
	roots: HashMap<Digest, u32>,
	/// The height from which the headers of the chain are yet to be
	/// told of as settled: and the height up to which the store has
	/// any by their heights, as far as is known, which is more where
	/// the chain left another under what was settled of that.
	told: u32,
	top: u32,
	/// Of a chain that has applied nothing: the height under which the
	/// headers of the chain of the most work are settled, as those of
	/// the chain that is kept to are once there is one
	/// ([`Chain::sinks`]). A node that is taking the headers of a long
	/// chain, to begin from a block of it, then has not all of them in
	/// mind. And the headers of that chain from there up to those that
	/// are yet to be told of, which are in mind until the store has
	/// them.
	sunk: u32,
	lead: Vec<Digest>,
	/// The id of the first header.
	began: Digest,
	/// How many headers under the last are in mind at the least
	/// ([`LIVE`]).
	live: u32,
	/// The blocks of the chain that is kept to, from the first after
	/// the base, each with what takes it back: `undo` of them at the
	/// most.
	applied: Vec<Applied>,
	undo: usize,
	/// The height of the block that the node began from by a proof,
	/// with no block before it applied here: nothing, if it began
	/// from the beginning.
	begun: u32,
	outputs: Outputs,
	/// The names that are registered, as they are after the last
	/// block.
	names: Names,
	/// The headers whose transactions were forgotten, for not holding,
	/// since that was last asked.
	forgotten: Vec<Digest>,
	/// The work of headers that was done before they were given to
	/// the chain, by whoever gives them: what each one's came to, by
	/// the header's id ([`Chain::worked`]).
	worked: HashMap<Digest, Option<Digest>>,
	/// Whether the proof of a block is checked by whoever gives the
	/// block, and not by the chain when the block is applied: and the
	/// blocks that are had and wait for that ([`Chain::defer_proofs`]).
	defers: bool,
	unverified: Vec<Digest>,
	/// What became of the state, each time that the chain went from
	/// one block to another, since that was last asked: and how many
	/// times it has, which each is numbered by.
	changes: Vec<Change>,
	seq: u64,
	/// The number of the change by which the state was last begun
	/// anew: what was kept of the state before that is not what the
	/// outputs are over.
	anew: u64,
	/// What the state was last set over, and up to which change that
	/// has it: and how many times it has been set over anything.
	over: Option<Over>,
	rebased: u64,
	/// The header that the chain was going over to, when it stopped
	/// short of it for having too much of the state in mind
	/// ([`MIND_MOST`]): to be gone on to when what keeps the state has
	/// caught up ([`Chain::go_on`]).
	resumes: Option<Digest>,
	mind_most: usize,
	mind_stop: usize,
	/// A block that was applied ahead, if one was given and the
	/// chain has not come to its block yet ([`Chain::ahead`]).
	ahead: Option<Ahead>,
	/// How many such the chain has taken for its own.
	#[cfg(test)]
	adopted: usize,
	/// The blocks that are not in mind, where there is a store that
	/// has them: and the headers whose blocks are in mind, and are
	/// not yet known to be in it.
	blocks: Option<Arc<dyn Blocks>>,
	held: HashSet<Digest>,
	/// Who checks the proofs of blocks, if blocks are to have them.
	proofs: Option<Arc<dyn Proofs>>,
	/// Whether a proof is taken for one without being checked: as it
	/// is where the chain is read from what was kept of it, which was
	/// checked when it was kept.
	trusting: bool,
}

/// What the work of the first header of each network came to, of
/// those that it was done for, or that were told of
/// ([`Network::first_known`]).
static FIRSTS: Mutex<Vec<(Network, Digest)>> = Mutex::new(Vec::new());

impl Network {
	/// The first header: of no block before it, with nothing spent or
	/// made.
	/// The root of the outputs that the chain begins with.
	pub fn outputs(&self) -> Digest {
		self.start
			.map_or_else(|| Outputs::new().root(), |(root, _)| root)
	}

	/// How far a chain has come at its beginning: with the outputs it
	/// begins with.
	pub fn reach(&self) -> Reach {
		let mut reach = Reach::beginning();
		if let Some((root, next)) = self.start {
			(reach.outputs, reach.next) = (root, next);
		}
		reach
	}

	/// The first header, with no mix: all that its work is done on.
	fn unworked(&self) -> Header {
		let names = Tree::new(HEIGHT_MOST, Domain::Names).root();
		Header {
			before: [0; 32],
			height: 0,
			time: self.began,
			body: body_of(&[0; 32], &[0; 32]),
			state: state_of(&self.outputs(), &names),
			statement: self.reach().hash(),
			aux: self.named,
			mix: [0; 32],
			nonce: self.nonce,
		}
	}

	/// What the mix of the first header is kept by, where it is kept
	/// ([`first_kept`]): all that the work is done on, and of which
	/// kind the work is. Another network's is another.
	fn first_key(&self) -> Vec<u8> {
		let header = self.unworked();
		let work = &self.work;
		let params = [
			work.steps,
			work.reads,
			work.log_items,
			work.log_most,
			work.epoch,
			work.log_cache,
		];
		let params = params.iter().flat_map(|param| param.to_le_bytes());
		let key = header.work().into_iter().chain(header.nonce);
		key.chain(params).collect()
	}

	/// What the network is known by, where one is to be told from
	/// another: a hash of all that the work of its first header is done
	/// on, and of which kind the work is. A wallet's keys are made with
	/// it ([`crate::wallet`]), so that those of one network are no keys
	/// of another.
	pub fn identity(&self) -> Digest {
		crate::blake3::hash(&self.first_key())
	}

	/// Notes what the work of the first header comes to, `mix`, where
	/// that is known already, as from a store that has it
	/// ([`first_kept`]): so that the work, which takes the making of
	/// the cache that all work is done with, is not done to know the
	/// header, and a node is not that much longer in starting.
	pub fn first_known(&self, mix: Digest) {
		let mut made = FIRSTS.lock().unwrap_or_else(PoisonError::into_inner);
		if !made.iter().any(|(network, _)| network == self) {
			made.push((*self, mix));
		}
	}

	pub fn beginning(&self) -> Header {
		let mut header = self.unworked();
		// Its mix is what its work comes to, with its nonce: so that the proof of the block after it shows the
		// work of this header as of any other. It meets no target, and
		// is asked to meet none. The work is done once for a network,
		// however often its first header is asked for.
		let mut made = FIRSTS.lock().unwrap_or_else(PoisonError::into_inner);
		let known = made.iter().find(|(network, _)| network == self);
		header.mix = match known {
			Some((_, mix)) => *mix,
			None => {
				let mix = work::work(&self.work, 0, &header.work(), &header.nonce).mix;
				made.push((*self, mix));
				mix
			}
		};
		header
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
			body: Some(Body::default()),
			proof: Vec::new(),
			checked: true,
			proven: true,
			kept: false,
		};
		Self {
			network,
			known: HashMap::from([(began, first)]),
			sums: BTreeSet::from([(Work::default(), Reverse(began))]),
			after: HashMap::new(),
			below: vec![began],
			floor: 0,
			roots: HashMap::new(),
			told: 0,
			top: 0,
			sunk: 0,
			lead: Vec::new(),
			began,
			live: LIVE,
			applied: Vec::new(),
			undo: UNDO,
			begun: 0,
			outputs: Outputs::new().marked(),
			names: Names::new().marked(),
			forgotten: Vec::new(),
			worked: HashMap::new(),
			defers: false,
			unverified: Vec::new(),
			changes: Vec::new(),
			seq: 0,
			anew: 0,
			over: None,
			rebased: 0,
			resumes: None,
			mind_most: MIND_MOST,
			mind_stop: MIND_STOP,
			ahead: None,
			#[cfg(test)]
			adopted: 0,
			blocks: None,
			held: HashSet::new(),
			proofs: None,
			trusting: false,
		}
	}

	/// The chain, with no block taken that has not a proof that
	/// `proofs` finds to be one.
	pub fn proven_by(mut self, proofs: Arc<dyn Proofs>) -> Self {
		self.proofs = Some(proofs);
		self
	}

	/// Who makes and checks the proofs of blocks, if blocks are to
	/// have them.
	pub fn proofs(&self) -> Option<Arc<dyn Proofs>> {
		self.proofs.clone()
	}

	/// The transactions of the block of the header `id`, and its
	/// proof, if the block is had: from mind, or read from the store.
	/// Nothing, too, for one that the store has and that is no block
	/// as it is kept.
	fn read(&self, id: &Digest) -> Option<(Body, Vec<u8>)> {
		// (Of a header that is not in mind, as one that is settled is
		// not: whatever the store has for it.)
		let Some(known) = self.known.get(id) else {
			return body::unpack(&self.blocks.as_ref()?.block(id)?);
		};
		if let Some(body) = &known.body {
			return Some((body.clone(), known.proof.clone()));
		}
		let kept = self.blocks.as_ref().filter(|_| known.kept)?;
		body::unpack(&kept.block(id)?)
	}

	/// Whether the transactions of the block of the header `id` are
	/// had.
	pub fn has(&self, id: &Digest) -> bool {
		match self.known.get(id) {
			Some(known) => known.had(),
			None => self.blocks.as_ref().is_some_and(|blocks| blocks.has(id)),
		}
	}

	/// The proof of the block of the header `id`, as it came with the
	/// block: if the block is had, and has one.
	pub fn proof(&self, id: &Digest) -> Option<Vec<u8>> {
		self.read(id)
			.map(|(_, proof)| proof)
			.filter(|proof| !proof.is_empty())
	}

	/// The block of the header `id` as it is sent and kept, if its
	/// transactions are had: with its proof ([`body::pack`]). Not one
	/// whose proof is not yet found to hold ([`Chain::held`]).
	pub fn block(&self, id: &Digest) -> Option<Vec<u8>> {
		let Some(known) = self.known.get(id) else {
			return self.blocks.as_ref()?.block(id);
		};
		if !self.given(id) {
			return None;
		}
		if let Some(body) = &known.body {
			return Some(body::pack(body, &known.proof));
		}
		self.blocks.as_ref().filter(|_| known.kept)?.block(id)
	}

	/// Where the block of the header `id` is to be had from, as
	/// [`Chain::block`] gives it: for whoever would not keep the chain
	/// waiting while it is read. A block whose proof is checked and
	/// holds, but which is not applied yet, is had too: so it is passed
	/// on in the time that its proof takes to check, and not in the time
	/// that applying it takes besides ([`Chain::proven`]). One whose
	/// proof is not checked yet is not: its header's work and its body
	/// say nothing of the proof that came with it, which anyone may have
	/// put there.
	pub fn held(&self, id: &Digest) -> Option<Held> {
		let Some(known) = self.known.get(id) else {
			let kept = self.blocks.as_ref().filter(|blocks| blocks.has(id))?;
			return Some(Held::Kept(Arc::clone(kept)));
		};
		if !self.given(id) {
			return None;
		}
		if let Some(body) = &known.body {
			return Some(Held::Bytes(body::pack(body, &known.proof)));
		}
		let kept = self.blocks.as_ref().filter(|_| known.kept)?;
		Some(Held::Kept(Arc::clone(kept)))
	}

	/// The leaves that the header `id`'s miner's bytes are the root
	/// of, if the store has them ([`crate::auxiliary`]).
	pub fn leaves(&self, id: &Digest) -> Option<Leaves> {
		self.blocks.as_ref()?.leaves(id)
	}

	/// The consensus file of the hash `hash`, if the store has it, and
	/// whether it has ([`crate::consensus`]).
	pub fn consensus_file(&self, hash: &Digest) -> Option<Vec<u8>> {
		self.blocks.as_ref()?.consensus_file(hash)
	}

	pub fn has_consensus_file(&self, hash: &Digest) -> bool {
		let blocks = self.blocks.as_ref();
		blocks.is_some_and(|blocks| blocks.has_consensus_file(hash))
	}

	/// Has the proofs of blocks be checked by whoever gives the
	/// blocks, before the chain goes on by them, if proofs can be
	/// checked so ([`Proofs::apart`]). A block that is given is then
	/// had, and waits ([`Chain::unverified`]): the chain does not go
	/// over to it, or past it, until it is told that the proof holds
	/// ([`Chain::verified`]). So the checking of a proof, which is
	/// long, keeps nobody waiting on the chain.
	pub fn defer_proofs(&mut self) {
		self.defers = self.proofs.as_ref().is_some_and(|proofs| proofs.apart());
	}

	/// Whether the block of the header `id`, if it is had, may be given
	/// to others: not one that waits for its proof to be checked, unless
	/// it was found to hold ([`Chain::proven`]).
	fn given(&self, id: &Digest) -> bool {
		let proven = self.known.get(id).is_some_and(|known| known.proven);
		proven || !self.awaits(id)
	}

	/// The proof `proof` of the block of the header `id`, which waits
	/// for it, was checked apart and holds: the block may be given to
	/// others from now on, while it waits to be applied. Whether it was
	/// waiting so, and is not given already.
	pub fn proven(&mut self, id: &Digest, proof: &[u8]) -> bool {
		if !self.awaits(id) {
			return false;
		}
		let Some(known) = self.known.get_mut(id) else {
			return false;
		};
		let was = known.proven;
		known.proven |= known.proof == proof;
		known.proven && !was
	}

	/// Whether the block of the header `id` is had and waits for its
	/// proof to be checked.
	pub fn awaits(&self, id: &Digest) -> bool {
		let waits = |known: &Known| known.body.is_some() && !known.checked;
		self.defers && !self.trusting && self.known.get(id).is_some_and(waits)
	}

	/// The blocks that wait for their proofs to be checked, since
	/// this was last asked: each with its header and its proof, and
	/// its transactions, whose signatures are to be checked with it.
	pub fn unverified(&mut self) -> Vec<Unverified> {
		let waiting = std::mem::take(&mut self.unverified);
		let block = |id: &Digest| {
			let known = self.known.get(id).filter(|_| self.awaits(id))?;
			Some((*id, known.header, known.body.clone()?, known.proof.clone()))
		};
		waiting.iter().filter_map(block).collect()
	}

	/// The proof `proof` of the block of the header `id` was checked,
	/// and its transactions' signatures: and they hold, or do not.
	/// If it is the proof that the block has.
	/// A block whose proof holds is gone over to as any block that
	/// is taken, and whether the chain is then at another block is
	/// given. One whose proof does not hold is forgotten.
	pub fn verified(&mut self, id: &Digest, proof: &[u8], held: bool) -> Result<bool, Invalid> {
		// A block that was applied ahead is for now, if it is for
		// anything: it is not kept past this.
		let ahead = self.ahead.take();
		let known = self.known.get_mut(id).ok_or(Invalid::NoHeader)?;
		if known.body.is_none() || known.proof != proof || known.checked {
			return Ok(false);
		}
		if !held {
			(known.body, known.proof, known.kept) = (None, Vec::new(), false);
			self.held.remove(id);
			self.forgotten.push(*id);
			return Err(Invalid::Proof);
		}
		known.checked = true;
		self.ahead = ahead;
		let moved = self.advance(id);
		self.ahead = None;
		moved
	}

	/// Of `headers`, those whose work is worth doing before they are
	/// given to the chain: each is not known, comes after a header
	/// that is known or that is one of these before it, and claims a
	/// result that meets its target, which is two hashes to see.
	///
	/// With `expected` set, they are headers that were asked for, of
	/// a peer, and are on their way one message behind another: one
	/// whose header before is not known is then worth it too, that
	/// header being in a message that has not been taken yet. `now` is
	/// the time, in seconds.
	pub fn unworked(&self, headers: &[Header], expected: bool, now: u64) -> Vec<Header> {
		let mut worth: Vec<Header> = Vec::new();
		for header in headers {
			if self.knows(header) {
				continue;
			}
			// (If it could be a header at all: what it claims of its work
			// is to meet the target of a header of its height and about
			// its time, as of one that is told of with none before it
			// known ([`Chain::plausible`]). Else whoever is asked for
			// headers has the work of any bytes done, some milliseconds
			// each, for the sending of them.)
			if expected && !self.known.contains_key(&header.before) {
				if self.plausible(header, now) {
					worth.push(*header);
				}
				continue;
			}
			let among = worth.iter().rev();
			let among = among.map(|before| (before.id(), before.height, before.time));
			let among = among.clone().find(|(id, ..)| *id == header.before);
			let known = self.known.get(&header.before);
			let sum = known.map(|known| known.sum);
			let known = known.map(|known| (header.before, known.header.height, known.header.time));
			let Some((_, height, time)) = known.or(among) else {
				continue;
			};
			let network = &self.network;
			let target = network.schedule.after(network.began, height, time);
			// (Nor is the work of one that is light, which is not
			// taken: [`Chain::light`].)
			if sum.is_some_and(|sum| self.light(&sum, &target)) {
				continue;
			}
			let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
			if target.met(&claimed) {
				worth.push(*header);
			}
		}
		worth
	}

	/// The work of some headers, done before they are given to the
	/// chain: what each one's came to ([`Header::worked`]), by the
	/// header's id. It is used for those headers when they are taken,
	/// in the stead of doing it then: which may be some messages
	/// later, for headers that came before their turn. No more is
	/// kept of it than a few askings' worth.
	pub fn worked(&mut self, done: Vec<(Digest, Option<Digest>)>) {
		if self.worked.len() + done.len() > WORKED_MOST {
			self.worked.clear();
		}
		self.worked.extend(done);
	}

	/// The id of the last block of the chain that is kept to.
	pub fn best(&self) -> Digest {
		let base = *self.below.last().expect("the beginning");
		self.applied.last().map_or(base, |applied| applied.id)
	}

	/// Its height.
	pub fn height(&self) -> u32 {
		self.base() + self.applied.len() as u32
	}

	/// The height of the lowest block that the chain can be taken
	/// back to: what the blocks up to it did is not kept. A chain of
	/// more work that parted before it is not gone over to by taking
	/// blocks back.
	pub fn base(&self) -> u32 {
		(self.floor + self.below.len() as u32).saturating_sub(1)
	}

	/// The height of the block that this node began from by a proof,
	/// with no block before it applied here: nothing, if it began
	/// from the beginning.
	pub fn begun(&self) -> u32 {
		self.begun
	}

	/// The next position as it was before the block of the chain at
	/// the height `height`: which is the position that the block's
	/// first output took. None, of a block that the chain cannot be
	/// taken back past, or has not.
	pub fn next_before(&self, height: u32) -> Option<u64> {
		let above = height.checked_sub(self.base())?.checked_sub(1)?;
		self.applied.get(above as usize).map(|applied| applied.next)
	}

	/// Whether the chain is at its beginning, with no block after: as
	/// it is when a node first starts.
	pub fn fresh(&self) -> bool {
		self.height() == 0
	}

	/// Keeps what takes back the last `most` blocks, and of no more:
	/// from now, and of those that are applied.
	pub fn keep_undo(&mut self, most: usize) {
		self.undo = most;
		self.trim();
	}

	/// Lets go of what takes back the blocks that are more than are
	/// kept: the base is then the last of them.
	fn trim(&mut self) {
		let over = self.applied.len().saturating_sub(self.undo);
		let gone = self.applied.drain(..over);
		self.below.extend(gone.map(|applied| applied.id));
	}

	/// What became of the state each time that the chain went from one
	/// block to another, since this was last asked: for whoever keeps
	/// the state, to write in that order.
	pub fn changes(&mut self) -> Vec<Change> {
		std::mem::take(&mut self.changes)
	}

	/// Notes that the state went from being after the block `from` to
	/// being as it is, in which the outputs at `positions` and the
	/// names at `places` may be other than they were: with what takes
	/// the last block back, if it was applied.
	fn changed(&mut self, from: Digest, positions: &[u64], places: &[u128], undo: Option<Undo>) {
		let pieces = Pieces::of(&self.outputs, &self.names, positions, places);
		self.noted(from, pieces, undo);
	}

	/// The same, with what of the state is other than it was found
	/// already.
	fn noted(&mut self, from: Digest, pieces: Pieces, undo: Option<Undo>) {
		self.seq += 1;
		let (settled, unsettled) = self.settles();
		let change = Change {
			seq: self.seq,
			from,
			to: self.best(),
			height: self.height(),
			next: self.outputs.next(),
			anew: false,
			staged: false,
			records: pieces.records,
			named: pieces.named,
			settled,
			unsettled,
			undo,
		};
		self.changes.push(change);
	}

	/// What the names had, where the block of the header `id` put a
	/// record, before it did: of a block of the chain that can be
	/// taken back.
	pub fn named_before(&self, id: &Digest) -> Option<&Named> {
		let applied = self.applied.iter().rev().find(|applied| applied.id == *id);
		applied.map(|applied| &applied.named)
	}

	/// The id of the block of that chain at the height `height`.
	pub fn at(&self, height: u32) -> Option<Digest> {
		if let Some(above) = height.checked_sub(self.base() + 1) {
			return self.applied.get(above as usize).map(|applied| applied.id);
		}
		match height.checked_sub(self.floor) {
			Some(over) => self.below.get(over as usize).copied(),
			// One that is settled, as the store has it.
			None => self.settled(height).map(|(id, _)| id),
		}
	}

	/// The header of that chain at the height `height`, which is under
	/// the floor, as it was settled: its id, and the work of the chain
	/// up to it.
	fn settled(&self, height: u32) -> Option<(Digest, Work)> {
		let under = height < self.under();
		self.blocks.as_ref().filter(|_| under)?.settled(height)
	}

	/// The height under which headers are settled, and not in mind:
	/// those of the chain that is kept to, or, of a chain that has
	/// applied nothing, those of the chain of the most work.
	fn under(&self) -> u32 {
		self.floor.max(self.sunk)
	}

	/// The header of the id `id` at the height `height`: one in mind,
	/// or one of that chain that is settled, read from the store.
	fn lineage(&self, id: &Digest, height: u32) -> Option<Header> {
		if let Some(known) = self.known.get(id) {
			return Some(known.header);
		}
		// (The first header is in no store: it is the network's.)
		if height == 0 && *id == self.began && self.floor > 0 {
			return Some(self.network.beginning());
		}
		let settled = self.settled(height).filter(|(settled, _)| settled == id);
		settled.and_then(|_| self.blocks.as_ref()?.header(height, id))
	}

	/// The header of that chain at the height `height`: read from the
	/// store, if it is settled.
	pub fn header_at(&self, height: u32) -> Option<Header> {
		let id = self.at(height)?;
		self.lineage(&id, height)
	}

	/// The headers of that chain from the height `from` on, one after
	/// another, `most` of them at the most: as a peer that asks for
	/// them is sent them. Those that are settled are read from the
	/// store, together.
	pub fn headers_from(&self, from: u32, most: usize) -> Vec<Header> {
		let mut headers = Vec::new();
		// (The first header is in no store, and is seldom asked for:
		// by itself, then.)
		if (1..self.floor).contains(&from)
			&& let Some(blocks) = &self.blocks
		{
			let settled = (self.floor - from) as usize;
			headers = blocks.headers(from, most.min(settled));
			if headers.len() < most.min(settled) {
				return headers;
			}
		}
		let rest = from.saturating_add(headers.len() as u32)..;
		let rest = rest.map_while(|height| self.header_at(height));
		headers.extend(rest.take(most - headers.len()));
		headers
	}

	/// Whether `header` is known: in mind, or of that chain and
	/// settled.
	pub fn knows(&self, header: &Header) -> bool {
		let id = header.id();
		self.known.contains_key(&id) || self.is_settled(header.height, &id)
	}

	fn is_settled(&self, height: u32, id: &Digest) -> bool {
		self.settled(height)
			.is_some_and(|(settled, _)| settled == *id)
	}

	/// The height of the header `id`, which is in mind or is one that
	/// headers in mind come after ([`Chain::kept`]).
	fn height_of(&self, id: &Digest) -> Option<u32> {
		let known = self.known.get(id).map(|known| known.header.height);
		known.or_else(|| self.roots.get(id).copied())
	}

	/// The headers of that chain that are settled by now, and were not
	/// told of as that before: those more than [`SETTLED_UNDER`] under
	/// the base, which no chain that the node goes over to by its
	/// blocks leaves, and under the last [`LIVE`] of the chain. Each with its height, its id, and the work of
	/// the chain up to it: to be kept by their heights, where there is
	/// a store ([`Change::settled`]).
	fn settles(&mut self) -> Settled {
		let upto = self.base().min(self.height().saturating_sub(self.live));
		let upto = upto.saturating_sub(SETTLED_UNDER);
		if self.blocks.is_none() {
			return Settled::default();
		}
		let settled = |height: u32| {
			let id = self.at(height)?;
			Some((height, id, self.known.get(&id)?.sum))
		};
		let settled: Vec<(u32, Digest, Work)> = (self.told..upto).map_while(settled).collect();
		self.told += settled.len() as u32;
		(settled, self.unsettles())
	}

	/// What the store has as settled over where the chain has been
	/// told of as that, which is of another chain: from where, and up
	/// to where, it is to be kept no longer. So that what is settled
	/// is ever of one chain, from the beginning on.
	fn unsettles(&mut self) -> (u32, u32) {
		let over = (self.told, self.top.max(self.told));
		self.top = self.told;
		match over.0 == over.1 {
			true => (0, 0),
			false => over,
		}
	}

	/// Of a chain that has applied nothing, and takes the headers of a
	/// chain to begin from a block of it: the headers of the chain of
	/// the most work that are settled by now, and were not told of as
	/// that before. Those under the last [`LIVE`] of it, and
	/// [`SETTLED_UNDER`] more: as of a chain that is kept to
	/// ([`Chain::settles`]). They are to be kept by their heights, and
	/// are then in mind no longer ([`Chain::sink`]). Nothing, of a
	/// chain with no store, or with blocks.
	///
	/// If the chain of the most work is another than the one that was
	/// told of, they are told of again from where it leaves that one.
	/// If it leaves it under what is in mind no longer, what is in
	/// mind of that one is forgotten: it comes after settled headers
	/// that are of this chain no more.
	pub fn sinks(&mut self) -> Settled {
		if !self.fresh() || self.floor > 0 || self.blocks.is_none() {
			return Settled::default();
		}
		let Some((_, Reverse(tip))) = self.sums.last().copied() else {
			return Settled::default();
		};
		// Back from the header of the most work, as far as is in mind:
		// to the first header, or to one that comes after a settled
		// one.
		let mut path = vec![tip];
		loop {
			let header = &self.known[path.last().expect("the last")].header;
			if header.height == 0 || !self.known.contains_key(&header.before) {
				break;
			}
			path.push(header.before);
		}
		path.reverse();
		let low = self.known[&path[0]].header.height;
		let last = low + path.len() as u32 - 1;
		if low < self.sunk {
			let over = |(_, height): &(&Digest, &u32)| **height >= low;
			let roots: Vec<Digest> = (self.roots.iter().filter(over))
				.map(|(id, _)| *id)
				.collect();
			for id in &roots {
				self.drop_after(id);
			}
			(self.sunk, self.told) = (low, low);
			self.lead.clear();
		}
		// What was told of and is in mind still is told of again from
		// where this chain is another.
		let of_path = |height: u32| height.checked_sub(low).and_then(|at| path.get(at as usize));
		let same = |(at, id): &(usize, &Digest)| of_path(self.sunk + *at as u32) == Some(*id);
		let same = self.lead.iter().enumerate().take_while(same).count();
		self.lead.truncate(same);
		self.told = self.sunk + same as u32;
		let upto = last.saturating_sub(self.live + SETTLED_UNDER);
		let mut settled = Vec::new();
		for height in self.told..upto {
			let id = path[(height - low) as usize];
			settled.push((height, id, self.known[&id].sum));
			self.lead.push(id);
		}
		self.told += settled.len() as u32;
		(settled, self.unsettles())
	}

	/// Lets go of the headers that were told of as settled so
	/// ([`Chain::sinks`]) and that `blocks` has by their heights: but
	/// the first header, which a chain that has applied nothing is at.
	/// One whose block is in mind is not let go, nor any after it.
	fn sink(&mut self, blocks: &Arc<dyn Blocks>) {
		let began = self.began;
		let minded = |id: &&Digest| {
			let body = |known: &Known| known.body.is_some();
			**id != began && self.known.get(*id).is_some_and(body)
		};
		let free = self.lead.iter().take_while(|id| !minded(id)).count();
		// As many of them as the store has by now: they are kept in
		// the order that they were told in, so that it has all up to
		// the last of them that it has.
		let there = |count: usize| {
			let settled = blocks.settled(self.sunk + count as u32 - 1);
			settled.map(|(id, _)| id) == Some(self.lead[count - 1])
		};
		let (mut has, mut lacks) = (0, free + 1);
		while has + 1 < lacks {
			let middle = has + (lacks - has) / 2;
			match there(middle) {
				true => has = middle,
				false => lacks = middle,
			}
		}
		let free = has;
		// The highest first: so that each is seen to have, after it,
		// only what stays in mind.
		for (at, id) in self.lead.drain(..free).enumerate().rev() {
			let height = self.sunk + at as u32;
			let mut after = self.after.remove(&id).unwrap_or_default();
			after.retain(|after| self.known.contains_key(after));
			if height > 0 {
				let Some(known) = self.known.remove(&id) else {
					continue;
				};
				self.sums.remove(&(known.sum, Reverse(id)));
			}
			if !after.is_empty() {
				if height > 0 {
					self.roots.insert(id, height);
				}
				self.after.insert(id, after);
			}
		}
		self.sunk += free as u32;
		// (A settled header that nothing in mind comes after any more,
		// as the one under those that were just let go, is not one
		// that whoever goes back comes to.)
		let (known, after) = (&self.known, &mut self.after);
		let live = |id: &Digest| {
			after
				.get(id)
				.is_some_and(|after| after.iter().any(|id| known.contains_key(id)))
		};
		let dead: Vec<Digest> = (self.roots.keys().filter(|id| !live(id)))
			.copied()
			.collect();
		for id in &dead {
			self.roots.remove(id);
			after.remove(id);
		}
		if self.known.capacity() > 4 * self.known.len().max(1024) {
			self.known.shrink_to_fit();
			self.after.shrink_to_fit();
		}
	}

	/// Takes into mind again the headers that are settled, of a chain
	/// that has applied nothing ([`Chain::sinks`]): for a node that is
	/// to apply the blocks of the chain from the first on, and not to
	/// begin from a block of it, which goes by the header of each.
	/// Whether they are all in mind then: they are not, if the store
	/// has not all of them.
	pub fn raise(&mut self) -> bool {
		if self.sunk == 0 {
			return true;
		}
		let Some(blocks) = self.blocks.clone() else {
			return false;
		};
		let most = self.sunk as usize - 1;
		let headers = blocks.headers(1, most);
		if headers.len() < most {
			return false;
		}
		// All of them are of this chain, one after another from the
		// first: each is taken after the one before it.
		let mut before = (self.began, 0);
		for header in &headers {
			if header.before != before.0 || header.height != before.1 + 1 {
				return false;
			}
			before = (header.id(), header.height);
		}
		(self.sunk, self.told) = (0, 0);
		self.lead.clear();
		self.roots.clear();
		let taken = |header: &Header| self.admit(header, None).is_ok();
		headers.iter().all(taken)
	}

	/// Lets go of the headers of that chain that `blocks` has by their
	/// heights, as settled, up to where they were last told of: the
	/// floor is then the first that it has not. One whose block is in
	/// mind still is not let go, nor any after it. A header of another
	/// chain that comes after one of them stays in mind, and whoever
	/// goes back from it comes to the chain there ([`Chain::kept`]).
	fn settle(&mut self, blocks: &Arc<dyn Blocks>) {
		let upto = self.told.min(self.base().saturating_sub(SETTLED_UNDER));
		if upto <= self.floor {
			return;
		}
		// All that was told of is there when the last of it is: it is
		// kept in the order that it was told in.
		let last = blocks.settled(upto - 1).map(|(id, _)| id);
		if last.is_none() || last != self.at(upto - 1) {
			return;
		}
		let mut gone = 0;
		for height in self.floor..upto {
			let at = (height - self.floor) as usize;
			let (id, next) = (self.below[at], self.below[at + 1]);
			let minded = |known: &Known| known.body.is_some() && height > 0;
			if self.known.get(&id).is_some_and(minded) {
				break;
			}
			let Some(known) = self.known.remove(&id) else {
				break;
			};
			self.sums.remove(&(known.sum, Reverse(id)));
			let mut after = self.after.remove(&id).unwrap_or_default();
			after.retain(|after| *after != next && self.known.contains_key(after));
			if !after.is_empty() {
				self.roots.insert(id, height);
				self.after.insert(id, after);
			}
			gone += 1;
		}
		self.below.drain(..gone);
		self.floor += gone as u32;
		// (Where many were let go at once, as when a node that took
		// every header begins from a proof, what held them is too.)
		if self.known.capacity() > 4 * self.known.len().max(1024) {
			self.known.shrink_to_fit();
			self.after.shrink_to_fit();
			self.below.shrink_to_fit();
		}
	}

	/// Forgets the header `id`, and every header after it that is in
	/// mind: what was after a header that is of no chain any more.
	fn drop_after(&mut self, id: &Digest) {
		let mut gone = vec![*id];
		while let Some(id) = gone.pop() {
			gone.extend(self.after.remove(&id).unwrap_or_default());
			if let Some(known) = self.known.remove(&id) {
				self.sums.remove(&(known.sum, Reverse(id)));
			}
			self.held.remove(&id);
			self.roots.remove(&id);
		}
	}

	/// The header of the most work that is known, and its height, if
	/// it is of more work than the chain that is kept to: but one in
	/// `spurned`, and any after one.
	pub fn heaviest(&self, spurned: &HashSet<Digest>) -> Option<(Digest, u32)> {
		let led = |id: &Digest| {
			let mut at = *id;
			while !self.rooted(&at) && !spurned.contains(&at) {
				at = self.known[&at].header.before;
			}
			self.rooted(&at)
		};
		let found = self.heavier().find(|(id, _)| led(id));
		found.map(|(id, known)| (*id, known.header.height))
	}

	/// Whether so much of the state is in mind, that what keeps it has
	/// not yet, that blocks which waited together are not all applied
	/// ([`MIND_MOST`]): whoever makes blocks waits meanwhile, and does not
	/// make another on what is not kept.
	pub fn waits_to_be_kept(&self) -> bool {
		self.over.is_some() && self.in_mind().0 > self.mind_most
	}

	/// How high the header of the most work that is known is: found at
	/// once, with no header gone back from, so that it can be asked as
	/// each message comes.
	pub fn known_height(&self) -> u32 {
		let most = self
			.sums
			.last()
			.and_then(|(_, Reverse(id))| self.known.get(id));
		most.map_or(self.height(), |known| known.header.height)
	}

	/// The headers that are known of more work than the chain that is
	/// kept to, those of the most work first: and of two of the same
	/// work, the one of the lesser id.
	fn heavier(&self) -> impl Iterator<Item = (&Digest, &Known)> {
		let least = self.known[&self.best()].sum;
		let over = (Bound::Excluded((least, Reverse([0; 32]))), Bound::Unbounded);
		let known = |(_, Reverse(id)): &(Work, Reverse<Digest>)| self.known.get_key_value(id);
		self.sums.range(over).rev().filter_map(known)
	}

	/// The height at which the chain of the header `id` leaves the
	/// chain that is kept to: the height of the header itself, if it
	/// is of that chain. Nothing, for one that is not known.
	pub fn parted(&self, id: &Digest) -> Option<u32> {
		let mut at = *id;
		while !self.rooted(&at) {
			at = self.known.get(&at)?.header.before;
		}
		// (A chain that has applied nothing is at the first header,
		// whatever is settled of the chain that it is to begin from.)
		self.height_of(&at).map(|height| match self.sunk {
			0 => height,
			_ => 0,
		})
	}

	/// The header at the height `height` of the chain of the header
	/// `id`: nothing, if that is higher than `id`, or `id` is not
	/// known.
	pub fn ancestor(&self, id: &Digest, height: u32) -> Option<Digest> {
		let mut at = *id;
		loop {
			// From where it comes to the chain that is kept to, the
			// header at that height is the chain's: which may be one
			// that is settled, and not in mind.
			if self.rooted(&at) {
				let over = self.height_of(&at)? >= height;
				let found = match height < self.under() {
					true => self.settled(height).map(|(id, _)| id),
					false => self.at(height),
				};
				return found.filter(|_| over);
			}
			let header = &self.known.get(&at)?.header;
			if header.height <= height {
				return (header.height == height).then_some(at);
			}
			at = header.before;
		}
	}

	/// Whether the chain may begin from the block of the header `id`
	/// ([`Chain::begin_at`]). It may if nothing has been applied. One
	/// that has blocks may if that header is not of the chain that is
	/// kept to, and there is a header after it, or it is itself one,
	/// of more work than that chain: it never begins again from a
	/// block of its own, which would be to go back, nor from one that
	/// leads to nothing better than it has.
	pub fn begins_at(&self, id: &Digest) -> bool {
		if !self.known.contains_key(id) {
			return false;
		}
		if self.fresh() {
			return true;
		}
		// Onward from it, by the headers, to the most work.
		let least = self.known[&self.best()].sum;
		let (mut onward, mut better) = (vec![*id], false);
		while let Some(at) = onward.pop().filter(|_| !better) {
			better = self.known[&at].sum > least;
			onward.extend(self.after.get(&at).into_iter().flatten());
		}
		better && !self.kept(id)
	}

	/// The outputs as they are after the last block, as bytes
	/// ([`Outputs::to_bytes`]): for a node that is to begin from them.
	pub fn snapshot(&self) -> Vec<u8> {
		self.outputs.to_bytes()
	}

	/// The outputs and the names as they were after the block of the
	/// header `id`: if that block is of the chain that is kept to, and
	/// is not below the base. They are those as they are, with each
	/// block after that one taken back: a copy, which is of what is in
	/// mind and no more.
	pub fn view_at(&self, id: &Digest) -> Option<(Outputs, Names)> {
		self.unwound(id).map(Unwound::view)
	}

	/// What those are made from, copied out: so that the blocks are
	/// taken back with the chain let go ([`Unwound::view`]).
	pub fn unwound(&self, id: &Digest) -> Option<Unwound> {
		let height = self.known.get(id)?.header.height;
		let above = height.checked_sub(self.base())? as usize;
		if self.at(height) != Some(*id) {
			return None;
		}
		Some(Unwound {
			outputs: self.outputs.clone(),
			names: self.names.clone(),
			after: self.applied[above..].to_vec(),
		})
	}

	/// Those outputs as bytes ([`Outputs::to_bytes`]).
	pub fn snapshot_at(&self, id: &Digest) -> Option<Vec<u8>> {
		self.view_at(id).map(|(outputs, _)| outputs.to_bytes())
	}

	/// Whether the header `id` states that the outputs after its block
	/// have a tree of the root `root`, that the next position is
	/// `next`, and that the names have a tree of the root `names`: as
	/// whoever is given those piece by piece is to know before any
	/// piece is taken for one of them.
	pub fn states(&self, id: &Digest, next: u64, root: &Digest, names: &Digest) -> bool {
		let Some(header) = self.header(id) else {
			return false;
		};
		let reach = Reach {
			height: header.height,
			next,
			outputs: *root,
			names: *names,
			tip: header.before,
		};
		reach.hash() == header.statement && state_of(root, names) == header.state
	}

	/// Sets the chain over what is kept of it by now: `state`, which
	/// has all that became of the state up to the change of the number
	/// `seq` ([`crate::pagestate::Snapshot`]), and `blocks`, which the
	/// store has. What the chain had in mind and those now have is let
	/// go: the outputs and the names, and the hashes of their trees,
	/// that were put up to that change, and the blocks. They are read
	/// from there when they are wanted.
	pub fn rebase(
		&mut self,
		state: (Arc<dyn Under>, Arc<dyn names::Under>),
		blocks: Arc<dyn Blocks>,
		seq: u64,
	) {
		// A state that is not yet the state as it was begun anew is one
		// that is not this chain's.
		if seq >= self.anew {
			self.outputs.rebase(Arc::clone(&state.0), seq);
			self.names.rebase(Arc::clone(&state.1), seq);
			self.over = Some((state.0, state.1, seq));
			self.rebased += 1;
		}
		self.reread(blocks);
	}

	/// Sets the chain over the store as it is by now, `blocks`, where
	/// nothing of the state is other than it was: the blocks that the
	/// chain had in mind and the store now has are let go, and what the
	/// chain read the store by before is let go with them.
	///
	/// That last is why it is done whenever the store is written, though
	/// it was of nothing of the chain's: the store keeps all that a
	/// commit gives up for as long as anything reads the store as it
	/// was before that commit ([`crate::store::Reader::snapshot`]), and
	/// a chain that read it as its last block left it, with no block
	/// since, would have it keep what every commit gave up after: of
	/// the peers, each minute, for as long as no block came.
	pub fn reread(&mut self, blocks: Arc<dyn Blocks>) {
		let kept: Vec<Digest> = self
			.held
			.iter()
			.filter(|id| blocks.has(id))
			.copied()
			.collect();
		for id in kept {
			self.held.remove(&id);
			if let Some(known) = self.known.get_mut(&id) {
				(known.body, known.proof, known.kept) = (None, Vec::new(), true);
			}
		}
		// And the headers that it has by their heights by now.
		match self.sunk > 0 || !self.lead.is_empty() {
			true => self.sink(&blocks),
			false => self.settle(&blocks),
		}
		self.blocks = Some(blocks);
	}

	/// How much is in mind that the state and the store would have:
	/// outputs, names and hashes of their trees, and blocks.
	pub fn in_mind(&self) -> (usize, usize) {
		let state = self.outputs.in_mind() + self.names.in_mind();
		(state, self.held.len())
	}

	/// Sets a chain that has applied nothing at the block of the
	/// height `at.0` and the id `at.1`, which a state was kept after,
	/// with that state: the outputs and the names, and what takes back
	/// each of the last blocks, by its height. The node began from the
	/// proof of the block at the height `at.2`. Nothing, and the chain
	/// is as it was, if they are not the state after that block: its
	/// header is not known, or does not state those outputs, or what
	/// takes a block back is not of the block of that height before it.
	fn resume(
		&mut self,
		at: (u32, Digest, u32),
		(outputs, names): (Outputs, Names),
		undo: Vec<(u32, Applied)>,
	) -> Option<()> {
		if self.seq != 0 || !self.applied.is_empty() {
			return None;
		}
		let header = &self.known.get(&at.1)?.header;
		let named = names.root();
		let stated = reached(header, &outputs, &named).hash() == header.statement;
		let state = state_of(&outputs.root(), &named) == header.state;
		if header.height != at.0 || !stated || !state {
			return None;
		}
		// The blocks that can be taken back: the last that are kept
		// of, one after another up to that block, and no more than
		// this chain takes back.
		let mut applied: Vec<Applied> = Vec::new();
		let (mut id, mut height) = (at.1, at.0);
		for (of, taken) in undo.into_iter().rev() {
			if applied.len() == self.undo || of != height || taken.id != id {
				break;
			}
			id = self.known.get(&id)?.header.before;
			height = height.checked_sub(1)?;
			applied.push(taken);
		}
		applied.reverse();
		// And the headers from the beginning to the block before
		// them, which is the base: those that are in mind, which are
		// all of them, or those from the floor on, the header under
		// which is the one that is settled there.
		let mut below = vec![id];
		let floor = loop {
			let header = self.known.get(below.last()?)?.header;
			if header.height == 0 {
				break 0;
			}
			if !self.known.contains_key(&header.before) {
				let under = self.settled(header.height - 1)?.0;
				(under == header.before && header.height == self.floor).then_some(())?;
				break header.height;
			}
			below.push(header.before);
		};
		below.reverse();
		let first = floor == 0 && below[0] != self.began;
		if floor + below.len() as u32 != height + 1 || floor != self.floor || first {
			return None;
		}
		for id in below
			.iter()
			.chain(applied.iter().map(|applied| &applied.id))
		{
			self.known.get_mut(id)?.checked = true;
		}
		self.begun = at.2;
		self.told = floor;
		(self.below, self.applied) = (below, applied);
		(self.outputs, self.names) = (outputs, names);
		Some(())
	}

	/// Begins from the block of the header `id`, with `outputs` as the
	/// outputs after it, and no block before it applied: for a node
	/// that has applied nothing, or one that is to go over to a
	/// better chain this way ([`Chain::begins_at`]), being too far
	/// behind it or unable to go back to where it parted. The block
	/// is had, with its proof,
	/// which is the chain's: it is checked against what the header
	/// states, and the outputs are held to that too, by their root and
	/// their next position. So whoever gave them, they are the
	/// outputs of that chain.
	pub fn begin_at(&mut self, id: &Digest, outputs: Outputs) -> Result<(), Invalid> {
		self.begin(id, (outputs, Names::new()), false)
	}

	/// The same, with outputs and names that are over a state that was
	/// received piece by piece ([`crate::pagereceive`]): none of them
	/// is in mind, and what is kept is told only that the state is that
	/// from now.
	pub fn begin_over(&mut self, id: &Digest, state: (Outputs, Names)) -> Result<(), Invalid> {
		self.begin(id, state, true)
	}

	fn begin(
		&mut self,
		id: &Digest,
		(outputs, names): (Outputs, Names),
		staged: bool,
	) -> Result<(), Invalid> {
		let known = self.known.get(id).ok_or(Invalid::NoHeader)?;
		if !self.begins_at(id) {
			return Err(Invalid::Begun);
		}
		let (header, proofs) = (&known.header, self.proofs.as_ref().ok_or(Invalid::Proof)?);
		let before = header.height.checked_sub(1);
		let before = before.and_then(|height| self.lineage(&header.before, height));
		let (Some((body, proof)), Some(before)) = (self.read(id), before) else {
			return Err(Invalid::Proof);
		};
		let held = match (self.trusting, self.defers && known.checked) {
			(true, _) => !proof.is_empty(),
			// Checked already, by whoever gave the block.
			(false, true) => true,
			(false, false) => proofs.check(&outputs, &before, header, &body, &proof),
		};
		if !held {
			return Err(Invalid::Proof);
		}
		let named = names.root();
		if reached(header, &outputs, &named).hash() != header.statement {
			return Err(Invalid::Statement);
		}
		if state_of(&outputs.root(), &named) != header.state {
			return Err(Invalid::State);
		}
		// The headers of its chain, from the beginning to it: those
		// that are in mind, which are all of them, or those after the
		// settled header that they come after. That one and those under
		// it are of this chain too, and stay as they are kept.
		let mut below = vec![*id];
		let floor = loop {
			let header = &self.known[below.last().expect("one that was put there")].header;
			if header.height == 0 {
				break 0;
			}
			if !self.known.contains_key(&header.before) {
				break header.height;
			}
			below.push(header.before);
		};
		below.reverse();
		// If it leaves the chain that was kept to under the floor, the
		// headers of that chain that are in mind come after settled
		// headers that are of no chain any more: they are forgotten,
		// with all after them.
		if floor < self.under() {
			let was = (self.floor > 0).then_some(self.below[0]);
			let over = |(_, height): &(&Digest, &u32)| **height >= floor;
			let roots: Vec<Digest> = (self.roots.iter().filter(over))
				.map(|(id, _)| *id)
				.collect();
			for id in roots.iter().chain(&was) {
				self.drop_after(id);
			}
		}
		// (The first header, which a chain that had applied nothing was
		// at, is under the floor now, as the settled headers are.)
		let began = self.began;
		let gone = Some(()).filter(|()| floor > 0);
		if let Some(known) = gone.and_then(|()| self.known.remove(&began)) {
			self.sums.remove(&(known.sum, Reverse(began)));
			let mut after = self.after.remove(&began).unwrap_or_default();
			after.retain(|after| self.known.contains_key(after));
			if !after.is_empty() {
				self.roots.insert(began, 0);
				self.after.insert(began, after);
			}
		}
		(self.floor, self.told, self.sunk) = (floor, floor, 0);
		self.lead.clear();
		self.known
			.get_mut(id)
			.expect("a header that is known")
			.checked = true;
		let from = self.best();
		self.begun = self.known[id].header.height;
		// All of the state is another, and is all in mind until it is
		// kept: what is kept of it is written from nothing, and the
		// state that was kept before is not under it.
		self.seq += 1;
		self.anew = self.seq;
		let (mut outputs, mut names) = (outputs.marked(), names.marked());
		outputs.restamp(self.seq);
		names.restamp(self.seq);
		(self.below, self.outputs, self.names) = (below, outputs, names);
		self.applied.clear();
		let state = &self.outputs;
		let record = |(position, record): (u64, Record)| (position, Some(record));
		// The outputs and the names, which are all in mind where the
		// state is not what was kept as it came.
		let (records, named) = match staged {
			true => (Vec::new(), Vec::new()),
			false => (state.records(), self.names.minded().0),
		};
		let (next, records) = (state.next(), records.into_iter().map(record).collect());
		let (settled, unsettled) = self.settles();
		let change = Change {
			seq: self.seq,
			from,
			to: *id,
			height: self.begun,
			next,
			anew: true,
			staged,
			records,
			named,
			settled,
			unsettled,
			undo: None,
		};
		self.changes.push(change);
		Ok(())
	}

	/// The outputs as they are after the last block.
	pub fn outputs(&self) -> &Outputs {
		&self.outputs
	}

	/// The names as they are after the last block.
	pub fn names(&self) -> &Names {
		&self.names
	}

	/// The header of the id `id`, if it is known.
	pub fn header(&self, id: &Digest) -> Option<&Header> {
		self.known.get(id).map(|known| &known.header)
	}

	/// The body of the block of the id `id`, if it is had.
	pub fn body(&self, id: &Digest) -> Option<Body> {
		self.read(id).map(|(body, _)| body)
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

	/// The middle one of the times of `header` and those before it,
	/// eleven in all, or as many as there are: after which the time of
	/// a header after it is to be.
	fn middle(&self, header: &Header) -> u64 {
		let mut times = Vec::with_capacity(MEDIAN);
		let mut at = Some(*header);
		while let Some(header) = at.filter(|_| times.len() < MEDIAN) {
			times.push(header.time);
			let before = header.height.checked_sub(1);
			at = before.and_then(|height| self.lineage(&header.before, height));
		}
		times.sort();
		times[times.len() / 2]
	}

	/// Takes the header `header`, at the time `now`: its id is given.
	/// One that is known already is taken again, with nothing done.
	pub fn take_header(&mut self, header: &Header, now: u64) -> Result<Digest, Invalid> {
		self.admit(header, Some(now))
	}

	/// Whether a header after one of the work `sum`, which is to meet
	/// `target`, is light: its chain is then of no more work than the
	/// most that is known, and it is itself of less than a [`LIGHT`]th
	/// of the work of a header after the best one.
	///
	/// A header's target follows from the height and the time of the
	/// header before it, and is never harder than the first: so a chain
	/// that leaves the node's own far back, with times as they would
	/// be had the work never grown, is made at the cost of the first
	/// blocks, however much the work has grown since. Such headers are
	/// not kept as they come, or anyone could fill a node with them:
	/// their chain is weighed first, with none of it kept
	/// ([`Weighed`]). A header of about the work of the best costs what
	/// a block does, and is taken.
	fn light(&self, sum: &Work, target: &Target) -> bool {
		let Some((most, Reverse(best))) = self.sums.last() else {
			return false;
		};
		let work = target.work();
		if sum.with(&work) > *most {
			return false;
		}
		let Some(best) = self.known.get(best).map(|known| &known.header) else {
			return false;
		};
		let network = &self.network;
		let after = network
			.schedule
			.after(network.began, best.height, best.time);
		let times = (1..LIGHT).fold(work, |times, _| times.with(&work));
		times < after.work()
	}

	/// Where a chain of headers that are not taken begins to be gone
	/// through: at the header before `header`, which is known. None,
	/// if it is not.
	pub fn weighs(&self, header: &Header) -> Option<Weighed> {
		let height = header.height.checked_sub(1)?;
		let last = self.lineage(&header.before, height)?;
		let sum = match self.known.get(&header.before) {
			Some(known) => known.sum,
			None => self.settled(height)?.1,
		};
		// The times of the eleven up to it, the oldest first.
		let (mut times, mut at) = (Vec::with_capacity(MEDIAN), Some(last));
		while let Some(header) = at.filter(|_| times.len() < MEDIAN) {
			times.push(header.time);
			let before = header.height.checked_sub(1);
			at = before.and_then(|height| self.lineage(&header.before, height));
		}
		times.reverse();
		Some(Weighed {
			last,
			id: header.before,
			times,
			sum,
		})
	}

	/// Goes on through such a chain by `header`, at the time `now`: it
	/// is held to all that a header is but its work, which is not
	/// done. That it claims a result that meets its target is seen,
	/// which is two hashes. Its id is given.
	pub fn weigh(
		&self,
		weighed: &mut Weighed,
		header: &Header,
		now: u64,
	) -> Result<Digest, Invalid> {
		if header.before != weighed.id {
			return Err(Invalid::Orphan);
		}
		if weighed.last.height.checked_add(1) != Some(header.height) {
			return Err(Invalid::Height);
		}
		let mut times = weighed.times.clone();
		times.sort();
		if header.time <= times[times.len() / 2] {
			return Err(Invalid::Early);
		}
		if header.time > now.saturating_add(AHEAD) {
			return Err(Invalid::Late);
		}
		let (network, earlier) = (&self.network, &weighed.last);
		let target = network
			.schedule
			.after(network.began, earlier.height, earlier.time);
		let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
		if !target.met(&claimed) {
			return Err(Invalid::Target);
		}
		if weighed.times.len() == MEDIAN {
			weighed.times.remove(0);
		}
		weighed.times.push(header.time);
		weighed.sum = weighed.sum.with(&target.work());
		(weighed.last, weighed.id) = (*header, header.id());
		Ok(weighed.id)
	}

	/// Whether `header`, which comes after no header that is known,
	/// could be a header of this network at the time `now`: it is not
	/// from later than a header may be, and what it claims of its work
	/// meets the target of a header of its height that came after one
	/// of about its time. A header far higher than the chain can be by
	/// then is one of a target that nothing meets: so whoever tells of
	/// a chain that high, to be asked for it, is known by the header
	/// that it tells of, at the cost of two hashes.
	///
	/// (The header before it may be of a somewhat later time than it,
	/// as headers are held only to the middle of the times before
	/// them: by no more than the times of headers are ahead of now.)
	pub fn plausible(&self, header: &Header, now: u64) -> bool {
		if header.time > now.saturating_add(AHEAD) {
			return false;
		}
		let Some(before) = header.height.checked_sub(1) else {
			return false;
		};
		let (network, time) = (&self.network, header.time.saturating_add(2 * AHEAD));
		let target = network.schedule.after(network.began, before, time);
		let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
		target.met(&claimed)
	}

	/// Whether such a chain is of more work than any that is known.
	pub fn outweighed(&self, weighed: &Weighed) -> bool {
		self.sums.last().is_none_or(|(most, _)| weighed.sum > *most)
	}

	/// Whether the work of `header` was done: by what was done of it
	/// before ([`Chain::worked`]), or done now.
	pub fn work_done(&mut self, header: &Header) -> bool {
		let claimed = work::claimed(&header.work(), &header.nonce, &header.mix);
		let done = self.worked.remove(&header.id());
		let worked = done.unwrap_or_else(|| header.worked(&self.network.work));
		worked == Some(claimed)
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
		if self.known.contains_key(&id) || self.is_settled(header.height, &id) {
			return Ok(id);
		}
		// Its work, if that was done before it was given.
		let done = self.worked.remove(&id);
		// The header before it: one in mind, or one of the chain that
		// is settled, which this one then leaves the chain after.
		let minded = self.known.get(&header.before);
		let minded = minded.map(|known| (known.header, known.sum, false));
		let settled = || {
			let height = header.height.checked_sub(1)?;
			let (settled, sum) = self.settled(height)?;
			let before = self.lineage(&header.before, height)?;
			(settled == header.before).then_some((before, sum, true))
		};
		let (before, sum, root) = minded.or_else(settled).ok_or(Invalid::Orphan)?;
		if before.height.checked_add(1) != Some(header.height) {
			return Err(Invalid::Height);
		}
		if header.time <= self.middle(&before) {
			return Err(Invalid::Early);
		}
		let (network, earlier) = (&self.network, &before);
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
			// (One that is light is not taken, and its work not done:
			// its chain is to be weighed first.)
			if self.light(&sum, &target) {
				self.worked.extend(done.map(|done| (id, done)));
				return Err(Invalid::Light);
			}
			let worked = done.unwrap_or_else(|| header.worked(&network.work));
			if worked != Some(claimed) {
				return Err(Invalid::Work);
			}
		}
		let known = Known {
			header: *header,
			sum: sum.with(&target.work()),
			body: None,
			proof: Vec::new(),
			checked: false,
			proven: false,
			kept: false,
		};
		if root {
			self.roots.insert(header.before, before.height);
		}
		self.sums.insert((known.sum, Reverse(id)));
		self.known.insert(id, known);
		self.after.entry(header.before).or_default().push(id);
		Ok(id)
	}

	/// Whether the header `id` is of the chain that is kept to.
	pub fn kept(&self, id: &Digest) -> bool {
		match self.known.get(id) {
			// (None in mind that is under the floor is: those of the
			// chain there are settled, and not in mind.)
			Some(known) => {
				let height = known.header.height;
				height >= self.floor && self.at(height) == Some(*id)
			}
			// One that is settled, which a header in mind comes after:
			// but of a chain that has applied nothing, which is at the
			// first header, and has none of the chain that those are
			// settled of.
			None => self.sunk == 0 && self.roots.contains_key(id),
		}
	}

	/// Whether the header `id` is of the chain that is kept to, or is
	/// a settled one that a header in mind comes after: where whoever
	/// goes back from a header, by the headers, comes to what is not
	/// in mind.
	fn rooted(&self, id: &Digest) -> bool {
		self.kept(id) || self.roots.contains_key(id)
	}

	/// The blocks from the chain that is kept to, through the header
	/// `id`, to the header of the most work that can be come to from
	/// it: all of whose transactions are had. Nothing, if those of
	/// `id` or of a block before it are not.
	fn way(&self, id: &Digest) -> Option<Vec<Digest>> {
		// A block whose proof waits to be checked by whoever gave it
		// is not gone over to, nor past.
		let ready = |id: &Digest| self.known[id].had() && !self.awaits(id);
		// Onward from it, to the most work.
		let (mut most, mut onward) = (*id, vec![*id]);
		while let Some(at) = onward.pop() {
			if self.known[&at].sum > self.known[&most].sum {
				most = at;
			}
			let after = self.after.get(&at).into_iter().flatten();
			onward.extend(after.filter(|after| ready(after)));
		}
		// And back from there, to the chain.
		let mut way = Vec::new();
		let mut at = most;
		while !self.kept(&at) {
			// (To a settled header that is not of the chain: the
			// blocks up to it are not to be had by their headers.)
			let known = self.known.get(&at)?;
			ready(&at).then_some(())?;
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
		// One that was applied ahead, to the state as it is: there is
		// nothing to go through.
		if let Some(ahead) = self.ahead_of(id) {
			self.adopt(ahead);
			return Ok(());
		}
		// The block, from mind or from the store: one that the store
		// has and that is no block is as one that does not hold.
		let (body, proof) = self.read(id).ok_or(Invalid::Malformed)?;
		let known = &self.known[id];
		let header = known.header;
		// Its proof, if blocks are to have one: which is checked once,
		// against the outputs as they are before it.
		if let (Some(proofs), false) = (&self.proofs, known.checked) {
			let before = &self.known[&header.before].header;
			let held = match self.trusting {
				true => !proof.is_empty(),
				false => proofs.check(&self.outputs, before, &header, &body, &proof),
			};
			if !held {
				return Err(Invalid::Proof);
			}
		}
		self.outputs.stamp(self.seq + 1);
		self.names.stamp(self.seq + 1);
		let (outputs, names) = (&mut self.outputs, &mut self.names);
		let (taken, next, named) = apply_body(outputs, names, &header, &body)?;
		self.known
			.get_mut(id)
			.expect("a header that is known")
			.checked = true;
		// What it did to the state: the outputs that it spent are
		// there no more, and those that it made are.
		let from = self.best();
		let spent = taken.iter().map(|(position, _)| *position);
		let positions: Vec<u64> = spent.chain(next..self.outputs.next()).collect();
		let places: Vec<u128> = named.iter().map(|(place, _)| *place).collect();
		self.applied.push(Applied {
			id: *id,
			taken: taken.iter().map(|(p, r)| (*p, Some(*r))).collect(),
			next,
			named: named.clone(),
		});
		self.changed(from, &positions, &places, Some((taken, next, named)));
		Ok(())
	}

	/// Takes back the last block of the chain that is kept to: its id
	/// is given.
	fn take_back(&mut self) -> Digest {
		let last = self.applied.pop().expect("a block that is applied");
		let made = last.next..self.outputs.next();
		self.outputs.stamp(self.seq + 1);
		self.names.stamp(self.seq + 1);
		let taken = spent_by(&self.outputs, &last.taken);
		self.outputs.undo(&taken, last.next);
		self.names.undo(&last.named);
		let spent = last.taken.iter().map(|(position, _)| *position);
		let positions: Vec<u64> = spent.chain(made).collect();
		let places: Vec<u128> = last.named.iter().map(|(place, _)| *place).collect();
		self.changed(last.id, &positions, &places, None);
		last.id
	}

	/// Takes `body` for the transactions of the block of the header
	/// `id`. They are held to the rules when the block can be applied:
	/// which is when its chain is of more work than the one that is
	/// kept to, and all the blocks of it are had. Whether the chain
	/// that is kept to is then another is given. If a block does not
	/// hold, its transactions are forgotten, and all is as it was.
	pub fn take_body(&mut self, id: &Digest, body: impl Into<Body>) -> Result<bool, Invalid> {
		self.take_block(id, body, Vec::new())
	}

	/// The same, of a block as it is sent and kept ([`body::pack`]).
	pub fn take_packed(&mut self, id: &Digest, bytes: &[u8]) -> Result<bool, Invalid> {
		let (body, proof) = body::unpack(bytes).ok_or(Invalid::Malformed)?;
		self.take_block(id, body, proof)
	}

	/// The same, with the block's proof: which is checked when the
	/// block is applied, if blocks are to have one.
	pub fn take_block(
		&mut self,
		id: &Digest,
		body: impl Into<Body>,
		proof: Vec<u8>,
	) -> Result<bool, Invalid> {
		// (As a body that came as bytes is held to, in reading them: so
		// that no node takes one of its own making that none other
		// would.)
		let body = body.into();
		let (spends, makes) = body.hashes();
		self.take_said(id, body, proof, body_of(&spends, &makes))
	}

	/// The same, of a block that was read already, with the chain let
	/// go of: `said` is what its transactions come to
	/// ([`body_of`], of [`Body::hashes`]), which is a hash of every one
	/// of them, and not made again here.
	pub fn take_said(
		&mut self,
		id: &Digest,
		body: Body,
		proof: Vec<u8>,
		said: Digest,
	) -> Result<bool, Invalid> {
		if body.len() > body::MOST {
			return Err(Invalid::Large);
		}
		let known = self.known.get_mut(id).ok_or(Invalid::NoHeader)?;
		if known.had() {
			return Ok(false);
		}
		// That it spends and makes what its header says is seen now,
		// and not when its turn to be applied comes: one that does not
		// is not kept in the place of the block until then.
		if said != known.header.body {
			return Err(Invalid::Body);
		}
		(known.body, known.proof, known.proven) = (Some(body), proof, false);
		self.held.insert(*id);
		// Where proofs are checked by whoever gives the block, the
		// block waits for that.
		if self.awaits(id) {
			self.unverified.push(*id);
			return Ok(false);
		}
		self.advance(id)
	}

	/// Goes over to the chain through the header `id`, whose block is
	/// had, if that is one of more work than the chain that is kept
	/// to, all of whose blocks are had: whether the chain is at
	/// another block for it.
	///
	/// A block on the way that does not hold is forgotten, and the way
	/// is tried again without it: so that the blocks before it, which
	/// hold, are gone over to if they are still more work than the
	/// chain that is kept to, and are not left unapplied for one that
	/// came after them. What did not hold is told of, wherever the
	/// chain came to.
	fn advance(&mut self, id: &Digest) -> Result<bool, Invalid> {
		let was = self.best();
		let (mut failed, mut to) = (None, *id);
		while let Err(invalid) = self.advance_once(&to) {
			failed.get_or_insert(invalid);
			// What did not hold is forgotten, and the way to it with it:
			// what is had of the most work now, that the chain can go on
			// to, is gone on to instead, as the blocks before the one that
			// was refused, or one beside it. (Each time, one more block is
			// forgotten: so this comes to an end.)
			let next = self
				.heavier()
				.map(|(id, _)| *id)
				.find(|id| self.way(id).is_some());
			match next {
				Some(next) => to = next,
				None => break,
			}
		}
		match failed {
			Some(invalid) => Err(invalid),
			None => Ok(self.best() != was),
		}
	}

	/// Goes on along a way that was stopped short of its end for having
	/// too much of the state in mind, if one was: as far as it may by
	/// now. Whether the chain is at another block for it. Whoever has
	/// the chain does it now and then, after [`Chain::rebase`].
	pub fn go_on(&mut self) -> bool {
		let Some(id) = self.resumes.take() else {
			return false;
		};
		// (A header that is known no longer, as one of a chain that was
		// let go of when the node began anew from a proof, is gone on
		// to no more.)
		if !self.known.contains_key(&id) {
			return false;
		}
		let was = self.best();
		// (A block on the way that does not hold is forgotten, and told
		// of, as ever.)
		let _ = self.advance(&id);
		self.best() != was
	}

	/// The same, once: all of the way, or none of it.
	fn advance_once(&mut self, id: &Digest) -> Result<bool, Invalid> {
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
		// The base is not taken back: a chain that parted before it
		// is not gone over to this way.
		let parted = self.known[&way[0]].header.height - 1;
		if parted < self.base() {
			return Ok(false);
		}
		let mut back = Vec::new();
		let was = self.known[&self.best()].sum;
		while self.height() > parted {
			back.push(self.take_back());
		}
		for (done, id) in way.iter().enumerate() {
			// Blocks that waited for one before them are not all applied
			// at once, where they only go on from the last block and so
			// much of the state is in mind already: each leaves what it
			// changed in mind until that is kept, and many full ones
			// together are hundreds of megabytes of it. The chain is at
			// the last that was applied, which is a chain of more work
			// than it was at, and goes on from there later.
			// (Of a chain that is over what keeps its state: one that is
			// all in mind has all of it in mind, and nothing catches up.)
			// (Nor the first of them, where there is twice as much: it
			// waits as the others do.)
			// (Where blocks were taken back for the way, it goes at the
			// least as far as a chain of more work than the one it left,
			// and stops after that as any other does.)
			let ahead = back.is_empty() || self.known[&self.best()].sum > was;
			let over = self.over.is_some() && ahead;
			let most = match done {
				0 => self.mind_stop,
				_ => self.mind_most,
			};
			if over && self.in_mind().0 > most {
				// (The one of the more work, where one was stopped short
				// of already: so that a block of a lighter chain that
				// comes meanwhile does not have the heavier forgotten.)
				let sum = |id: &Digest| self.known.get(id).map(|known| known.sum);
				let heavier = self.resumes.filter(|was| sum(was) > sum(last));
				self.resumes = Some(heavier.unwrap_or(*last));
				break;
			}
			if let Err(invalid) = self.apply(id) {
				for _ in 0..done {
					self.take_back();
				}
				for id in back.iter().rev() {
					self.apply(id).expect("a block that was applied");
				}
				let known = self.known.get_mut(id).expect("a header that is known");
				(known.body, known.proof, known.kept) = (None, Vec::new(), false);
				// (Nor is its proof one that was checked: another body
				// that came for the header would be taken on the word of
				// that.)
				(known.checked, known.proven) = (false, false);
				self.held.remove(id);
				self.forgotten.push(*id);
				return Err(invalid);
			}
		}
		self.trim();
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
		for (id, _) in self.heavier() {
			// Back from it to the chain: and if nothing on the way is
			// spurned, what is not had of it is what is wanted.
			let (mut way, mut at) = (Vec::new(), *id);
			while !self.rooted(&at) && !spurned.contains(&at) {
				let known = &self.known[&at];
				if !known.had() {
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

	/// The same, of every chain that is known of and is of more work
	/// than the one that is kept to, and not of the one of the most
	/// work alone: the chain of the most work first, `most` headers of
	/// each at the most. So that a chain whose blocks do not come, or
	/// do not hold, keeps a node from none that is of less work and
	/// can be had: any who has done the work of some headers can send
	/// them and nothing after.
	///
	/// What two chains share is of the first of them. And a chain that
	/// leaves another at a block that is not had is not among them
	/// until that block is: nothing of it can be applied before.
	pub fn ways(&self, most: usize, spurned: &HashSet<Digest>) -> Vec<Vec<Digest>> {
		// Of each header that has been gone by: whether all from the
		// chain to it is had, or nothing if it leads back to none.
		let mut gone: HashMap<Digest, Option<bool>> = HashMap::new();
		let mut ways = Vec::new();
		for (id, _) in self.heavier() {
			// Back from it to the chain, or to where a chain of more
			// work was gone by.
			let (mut back, mut at) = (Vec::new(), *id);
			let joins = loop {
				if self.kept(&at) {
					break Some(true);
				}
				// (Or back to a settled header that is not of the chain
				// that is kept to: the blocks under it are not asked
				// for by their headers, which are not in mind.)
				if spurned.contains(&at) || self.roots.contains_key(&at) {
					break None;
				}
				if let Some(joins) = gone.get(&at) {
					break *joins;
				}
				back.push(at);
				at = self.known[&at].header.before;
			};
			let mut had = joins;
			let mut way = Vec::new();
			for at in back.into_iter().rev() {
				if !self.known[&at].had() {
					way.push(at);
					had = had.map(|_| false);
				}
				gone.insert(at, had);
			}
			if joins == Some(true) && !way.is_empty() {
				way.truncate(most);
				ways.push(way);
			}
		}
		ways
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
		self.tip().build(transactions, time, aux)
	}

	/// As much of the chain as a wallet goes by ([`Seen`]), when the
	/// wallet has gone through the blocks `trail`, the last of them
	/// at the height `height`. The ids of the chain's blocks are
	/// given from the first height of those: and the blocks
	/// themselves from where the chain leaves what the wallet went
	/// through, which are those that the wallet is to go through.
	pub fn seen(&self, height: u32, trail: &[Digest]) -> Seen {
		let ours = self.height();
		let first = height.saturating_sub(trail.len().saturating_sub(1) as u32);
		let first = first.min(ours);
		// The last block that the wallet went through and that is of
		// the chain: none, if the two have no block in common here.
		let common = (trail.iter().rev().enumerate()).find_map(|(back, id)| {
			let at = height.checked_sub(back as u32)?;
			(self.at(at) == Some(*id)).then_some(at)
		});
		let block = |at: u32| {
			let id = self.at(at)?;
			let wanted = common.is_some_and(|common| at > common);
			let held = Some(()).filter(|()| wanted).and_then(|()| self.held(&id));
			Some((id, self.next_before(at), held))
		};
		Seen {
			best: self.best(),
			height: ours,
			first,
			blocks: (first..=ours).map_while(block).collect(),
			outputs: self.outputs.clone(),
			names: self.names.clone(),
		}
	}

	/// The chain at its last block, copied out ([`Tip`]).
	pub fn tip(&self) -> Tip {
		let id = self.best();
		Tip {
			network: self.network,
			id,
			header: self.known[&id].header,
			middle: self.middle(&self.known[&id].header),
			outputs: self.outputs.clone(),
			names: self.names.clone(),
			proofs: self.proofs.clone(),
			seq: self.seq,
			rebased: self.rebased,
		}
	}

	/// Gives the chain a block that was applied ahead
	/// ([`Tip::ahead`]). When the chain next applies a block, and it
	/// is that one, whose proof and signatures were checked, and the
	/// state is the one that was copied, with no change to it since,
	/// the state is made what that came to, and nothing is gone
	/// through with the chain held. If not, it is let go, and the
	/// block is applied as any is.
	pub fn ahead(&mut self, ahead: Ahead) {
		self.ahead = Some(ahead);
	}

	/// How many blocks that were applied ahead the chain has taken
	/// for its own.
	#[cfg(test)]
	pub(crate) fn adopted(&self) -> usize {
		self.adopted
	}

	/// The block that was applied ahead, if it is the block of the
	/// header `id` and is what applying that block now would come
	/// to: it is given up either way.
	fn ahead_of(&mut self, id: &Digest) -> Option<Ahead> {
		let ahead = self.ahead.take()?;
		let checked = self.defers && self.known.get(id).is_some_and(|known| known.checked);
		let same = ahead.before == self.best() && ahead.seq == self.seq;
		(ahead.id == *id && checked && same).then_some(ahead)
	}

	/// Makes the state what a block that was applied ahead came to.
	fn adopt(&mut self, ahead: Ahead) {
		let Ahead {
			id,
			rebased,
			mut outputs,
			mut names,
			undo: (taken, next, named),
			pieces,
			..
		} = ahead;
		// The chain was set over a store since the copy was made:
		// which what came of the copy is over then too. It has all
		// that the chain had, and more in mind, none of it put after
		// the change that the store has all up to.
		if let (Some((under, naming, upto)), true) = (&self.over, rebased != self.rebased) {
			outputs.rebase(Arc::clone(under), *upto);
			names.rebase(Arc::clone(naming), *upto);
		}
		#[cfg(test)]
		{
			self.adopted += 1;
		}
		let from = self.best();
		(self.outputs, self.names) = (outputs, names);
		self.applied.push(Applied {
			id,
			taken: taken.iter().map(|(p, r)| (*p, Some(*r))).collect(),
			next,
			named: named.clone(),
		});
		self.noted(from, pieces, Some((taken, next, named)));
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
/// And the headers of the chain that is kept to that are settled
/// ([`Chain::settle`]): each under its height, as its id and the work
/// of the chain up to it. They are there one after another from the
/// beginning, and one of them is of that chain if the header after it
/// that is in mind comes after it: those under it are then too.
const SETTLED_TABLE: &str = "settled";
/// And how far the blocks have been taken out of the store, of those
/// that are kept no longer ([`prune`]): the height up to which.
const PRUNED_TABLE: &str = "pruned";
/// And what the work of the network's first header comes to
/// ([`save_first`]).
const FIRST_TABLE: &str = "first";
const PRUNED_KEY: &[u8] = b"to";

/// The blocks of how many heights are taken out of the store at once.
pub const PRUNED_AT_ONCE: u32 = 1 << 10;

/// What a header is under, in the store.
fn header_key(header: &Header) -> Vec<u8> {
	[&header.height.to_be_bytes()[..], &header.id()].concat()
}

/// Puts `header` in the store.
pub fn save_header(txn: &mut Txn, header: &Header) -> Result<(), Error> {
	txn.put(HEADERS_TABLE, &header_key(header), &header.to_bytes())
}

/// Puts `settled` in the store, the headers of the chain that are
/// settled by now ([`Change::settled`]): before the state is kept as
/// it is after the change that told of them.
pub fn save_settled(
	txn: &mut Txn,
	(settled, unsettled): (&[Entry], (u32, u32)),
) -> Result<(), Error> {
	for (height, id, sum) in settled {
		let value = [&id[..], &sum.to_bytes()].concat();
		txn.put(SETTLED_TABLE, &height.to_be_bytes(), &value)?;
	}
	// And what was there over them, of another chain, is there no
	// longer ([`Change::unsettled`]).
	for height in unsettled.0..unsettled.1 {
		txn.delete(SETTLED_TABLE, &height.to_be_bytes())?;
	}
	Ok(())
}

/// What the work of the first header of `network` comes to, if
/// `store` has it ([`save_first`]).
pub fn first_kept(store: &Store, network: &Network) -> Result<Option<Digest>, Error> {
	let kept = store.table(FIRST_TABLE)?.get(&network.first_key())?;
	Ok(kept.and_then(|mix| Digest::try_from(&mix[..]).ok()))
}

/// Puts in the store what the work of the first header of `network`
/// comes to, `mix`: by all that the work is done on, so that it is
/// that network's and no other's.
pub fn save_first(txn: &mut Txn, network: &Network, mix: &Digest) -> Result<(), Error> {
	txn.put(FIRST_TABLE, &network.first_key(), mix)
}

/// How many headers `store` has settled, one after another from the
/// beginning.
pub fn settled_count(store: &Store) -> u32 {
	settled_to(&Stored::of(store))
}

/// How many it has, having had `count`, once `told` is put in it
/// ([`save_settled`]).
pub fn settled_after(count: u32, (settled, unsettled): (&[Entry], (u32, u32))) -> u32 {
	let told = settled.last().map_or(0, |settled| settled.0 + 1);
	match unsettled {
		(0, 0) => count.max(told),
		(from, _) => from,
	}
}

/// Takes out of the store the blocks of the settled headers under the
/// height `upto`, with what else is kept by them: from where this last
/// left off, and of `most` heights at the most. And every header of
/// another chain at those heights, with its block: none of them is of
/// a chain that the node can go over to by its blocks, and one that it
/// goes over to by a proof it takes the headers of again. From which
/// height, and up to which, they were taken out: the same, with
/// nothing to take out.
///
/// The headers of the chain stay: a node gives them to one that takes
/// the chain, which begins from the proof of a block near the last, and
/// asks for none of the blocks before it. What the cells that held the
/// blocks are used for after is whatever is next put in the store,
/// which is no longer for them.
pub fn prune(txn: &mut Txn, upto: u32, most: u32) -> Result<(u32, u32), Error> {
	let was = txn.table(PRUNED_TABLE)?.get(PRUNED_KEY)?;
	let was = was.and_then(|was| <[u8; 4]>::try_from(&was[..]).ok());
	let from = was.map_or(0, u32::from_be_bytes);
	let to = upto.min(from.saturating_add(most));
	if to <= from {
		return Ok((from, from));
	}
	let height = |key: &[u8]| {
		key.get(..4)
			.and_then(|height| <[u8; 4]>::try_from(height).ok())
	};
	let height = |key: &[u8]| height(key).map(u32::from_be_bytes);
	// The settled headers of those heights, one after another: no
	// further than there are any, as nothing is taken out by a height
	// whose header of the chain is not known.
	let mut settled: Vec<Digest> = Vec::new();
	let start = from.to_be_bytes();
	txn.table(SETTLED_TABLE)?.scan(&start, &mut |key, value| {
		let next = height(key) == Some(from + settled.len() as u32);
		let id = value.get(..32).and_then(|id| Digest::try_from(id).ok());
		match id.filter(|_| next && from + (settled.len() as u32) < to) {
			Some(id) => settled.push(id),
			None => return false,
		}
		true
	})?;
	let to = from + settled.len() as u32;
	// And the headers of other chains there.
	let mut others: Vec<Vec<u8>> = Vec::new();
	txn.table(HEADERS_TABLE)?.scan(&start, &mut |key, _| {
		let Some(at) = height(key).filter(|at| *at < to) else {
			return false;
		};
		if key.get(4..) != Some(&settled[(at - from) as usize][..]) {
			others.push(key.to_vec());
		}
		true
	})?;
	for id in &settled {
		forget_body(txn, id)?;
	}
	for key in &others {
		txn.delete(HEADERS_TABLE, key)?;
		if let Some(id) = key.get(4..).and_then(|id| Digest::try_from(id).ok()) {
			forget_body(txn, &id)?;
		}
	}
	txn.put(PRUNED_TABLE, PRUNED_KEY, &to.to_be_bytes())?;
	Ok((from, to))
}

/// Puts `body` in the store, as the body of the block of the header
/// `id`, with no proof.
pub fn save_body(txn: &mut Txn, id: &Digest, body: &Body) -> Result<(), Error> {
	save_encoded(txn, id, &body::pack(body, &[]))
}

/// Puts `bytes` in the store, as the block of the header `id`: which
/// they are, as it is sent ([`body::pack`]).
pub fn save_encoded(txn: &mut Txn, id: &Digest, bytes: &[u8]) -> Result<(), Error> {
	txn.put(BODIES_TABLE, id, bytes)
}

/// Takes the transactions of the block of the header `id` out of the
/// store.
pub fn forget_body(txn: &mut Txn, id: &Digest) -> Result<(), Error> {
	txn.delete(BODIES_TABLE, id)?;
	auxiliary::forget(txn, id)
}

/// How many blocks can be taken back, unless a chain is told another
/// number ([`Chain::keep_undo`]): a week of them. It is as many as the
/// state keeps what undoes ([`State::keep`]).
pub const UNDO: usize = 1008;

/// What a store has of the blocks, as one commit left it: read where
/// it is wanted, and never all of it. A store that cannot be read is
/// not one that a node goes on with, and whoever reads from it stops
/// there. (The state is not in the store, but in a file of its own:
/// [`crate::pagestate`].)
pub struct Stored {
	store: Snapshot,
}

impl Stored {
	/// What `store` has, as its last commit left it.
	pub fn of(store: &Store) -> Arc<Self> {
		Arc::new(Self {
			store: store.reader().snapshot(),
		})
	}

	/// Writes the file of the store to `to`
	/// ([`Snapshot::copy_file`]).
	#[cfg(test)]
	pub fn copy_file(&self, to: &std::path::Path) -> Result<(), Error> {
		self.store.copy_file(to)
	}

	/// The value of `key` in the table `name`.
	fn get(&self, name: &str, key: &[u8]) -> Option<Vec<u8>> {
		let table = self.store.table(name).unwrap_or_else(|err| unread(&err));
		table.get(key).unwrap_or_else(|err| unread(&err))
	}
}

/// Stops the thread that could not read the store.
fn unread(err: &Error) -> ! {
	panic!("the store could not be read: {}", err)
}

impl Blocks for Stored {
	fn block(&self, id: &Digest) -> Option<Vec<u8>> {
		self.get(BODIES_TABLE, id)
	}

	fn has(&self, id: &Digest) -> bool {
		let table = self.store.table(BODIES_TABLE);
		let table = table.unwrap_or_else(|err| unread(&err));
		let length = table.value_len(id).unwrap_or_else(|err| unread(&err));
		length.is_some()
	}

	fn settled(&self, height: u32) -> Option<(Digest, Work)> {
		let value = self.get(SETTLED_TABLE, &height.to_be_bytes())?;
		let (id, sum) = value.split_at_checked(32)?;
		let sum = <&[u8; 32]>::try_from(sum).ok()?;
		Some((Digest::try_from(id).ok()?, Work::from_bytes(sum)))
	}

	fn header(&self, height: u32, id: &Digest) -> Option<Header> {
		let key = [&height.to_be_bytes()[..], id].concat();
		let value = self.get(HEADERS_TABLE, &key)?;
		let header = <&[u8; header::BYTES]>::try_from(&value[..]).ok()?;
		Some(Header::from_bytes(header))
	}

	fn headers(&self, from: u32, most: usize) -> Vec<Header> {
		// Which they are, by their heights: and then the headers from
		// that height on, of which they are those.
		let mut ids = Vec::new();
		let table = self.store.table(SETTLED_TABLE);
		let table = table.unwrap_or_else(|err| unread(&err));
		let read = table.scan(&from.to_be_bytes(), &mut |key, value| {
			let at = from.checked_add(ids.len() as u32).map(u32::to_be_bytes);
			let next = at.is_some_and(|at| at == key) && value.len() == 64;
			if next {
				ids.push(Digest::try_from(&value[..32]).expect("of that many"));
			}
			next && ids.len() < most
		});
		read.unwrap_or_else(|err| unread(&err));
		let mut headers = Vec::new();
		let table = self.store.table(HEADERS_TABLE);
		let table = table.unwrap_or_else(|err| unread(&err));
		let read = table.scan(&from.to_be_bytes(), &mut |key, value| {
			let Some(id) = ids.get(headers.len()) else {
				return false;
			};
			let at = (from + headers.len() as u32).to_be_bytes();
			let (height, of) = key.split_at(key.len().min(4));
			// (Others of that height, of other chains, are passed by:
			// and once the height is past, there is no more to find.)
			if height == at && of == id {
				let header = <&[u8; header::BYTES]>::try_from(value);
				headers.extend(header.map(Header::from_bytes));
				return headers.len() < ids.len();
			}
			height <= &at[..]
		});
		read.unwrap_or_else(|err| unread(&err));
		headers
	}

	fn leaves(&self, id: &Digest) -> Option<Leaves> {
		self.get(auxiliary::TABLE, id)
			.as_deref()
			.and_then(auxiliary::from_bytes)
	}

	fn consensus_file(&self, hash: &Digest) -> Option<Vec<u8>> {
		self.get(consensus::TABLE, hash)
	}

	fn has_consensus_file(&self, hash: &Digest) -> bool {
		let table = self.store.table(consensus::TABLE);
		let table = table.unwrap_or_else(|err| unread(&err));
		let length = table.value_len(hash).unwrap_or_else(|err| unread(&err));
		length.is_some()
	}
}

/// What takes back each block of `state`'s window, by its height, the
/// highest last, as the state after the block of the height `height`:
/// the positions of the outputs that each spent, which the state keeps,
/// spent, for as long as the block can be undone, and which are read
/// from there when they are wanted ([`spent_by`]).
fn applied_of<B: Backend + 'static>(
	state: &State<B>,
	height: u32,
) -> Result<Vec<(u32, Applied)>, Error> {
	let Some(oldest) = state.oldest() else {
		return Ok(Vec::new());
	};
	let mut applied = Vec::new();
	for at in oldest..=height {
		let undo = state.undo_record(at)?.ok_or(Code::StoreCorrupt)?;
		let undone = Applied {
			id: undo.id,
			taken: undo
				.spent
				.iter()
				.map(|position| (*position, None))
				.collect(),
			next: undo.first,
			named: undo.named,
		};
		applied.push((at, undone));
	}
	Ok(applied)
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
	/// The height under which the headers were not read, being settled
	/// ([`Chain::settle`]): those above are counted, and no others.
	pub under: u32,
	/// The headers whose transactions the store has, and which are not
	/// transactions, or do not hold: to be taken out of it.
	pub bad: Vec<Digest>,
	/// The height of the block that the state was kept after, if one
	/// was kept: the blocks up to it were not applied again, and those
	/// that the store has after it were.
	pub state: Option<u32>,
}

/// The chain of `network` that `store` has, with `state` the state after
/// some block of it: its beginning alone, if the store has none. The
/// headers were held to the rules when they were put there, and their
/// work is not done again; the transactions of each block after the
/// state's are applied again, and so held to the rules again: but for
/// their proofs, which were checked when they were kept, and of which it
/// is only seen that each block has one, if `proofs` says that blocks are
/// to. The chain takes back as many blocks as the state can undo
/// ([`State::keep`]).
///
/// The headers of the chain that are settled are not read
/// ([`Chain::settle`]): only those from somewhat under the block that the
/// state can be taken back to, and what the store has by their heights of
/// those under them is taken for the chain. So a node is not longer in
/// starting for every block that there ever was. If what is settled is
/// not of the chain that the state is after, as a store may be left that
/// was written and whose state was not, every header is read, as from a
/// store with none settled.
pub fn load<B: Backend + 'static>(
	store: &Store,
	state: &State<B>,
	network: Network,
	proofs: Option<Arc<dyn Proofs>>,
) -> Result<Loaded, Error> {
	load_with(store, state, network, proofs, LIVE)
}

/// The same, of a chain that has `live` headers under its last in mind
/// at the least ([`LIVE`]).
fn load_with<B: Backend + 'static>(
	store: &Store,
	state: &State<B>,
	network: Network,
	proofs: Option<Arc<dyn Proofs>>,
	live: u32,
) -> Result<Loaded, Error> {
	let stored = Stored::of(store);
	// A store and a state of this network's chain, and of no other's:
	// what is settled begins with its first header, and a state that is
	// after no block is after that one. (A node of a network of tests,
	// on the data path of another, would otherwise take that chain for
	// its own, and go on from its tip and write to it.)
	let first = network.beginning().id();
	let tip = state.snapshot().tip();
	let settled = stored.settled(0).map(|(id, _)| id);
	if settled.is_some_and(|id| id != first) || (tip.0 == 0 && tip.1 != first) {
		return Err(Code::StoreNetwork.into());
	}
	// As far under the state's block as a chain that takes back what
	// the state can undo has settled: and no further than there are
	// headers settled, one after another from the beginning.
	let height = tip.0;
	let under = (state.keep() as u32)
		.max(live)
		.saturating_add(SETTLED_UNDER);
	let top = settled_to(&stored);
	// (Of a chain that has applied nothing, what is settled is of the
	// chain that it was taking the headers of: all of it.)
	let read = match height {
		0 => Read::Sunk(top),
		_ => Read::Floor(height.saturating_sub(under).min(top)),
	};
	let some = !matches!(read, Read::Sunk(0..=1) | Read::Floor(0));
	let fast = match some {
		true => load_from(store, state, network, proofs.clone(), (read, live))?,
		false => None,
	};
	let loaded = match fast {
		Some(loaded) => Some(loaded),
		None => load_from(store, state, network, proofs, (Read::All, live))?,
	};
	let mut loaded = loaded.ok_or(Code::StoreCorrupt)?;
	loaded.chain.top = top;
	Ok(loaded)
}

/// Which headers are read: all, or those from a height on, the headers
/// under which are settled, of the chain that is kept to or, of one
/// that has applied nothing, of the chain that it took the headers of.
#[derive(Clone, Copy)]
enum Read {
	All,
	Floor(u32),
	Sunk(u32),
}

/// How many headers `stored` has settled, one after another from the
/// beginning.
fn settled_to(stored: &Stored) -> u32 {
	let mut lacks: u32 = 1 << 10;
	while lacks < HIGHEST && stored.settled(lacks - 1).is_some() {
		lacks *= 2;
	}
	let mut has = 0;
	while has < lacks {
		let middle = has + (lacks - has) / 2;
		match stored.settled(middle) {
			Some(_) => has = middle + 1,
			None => lacks = middle,
		}
	}
	has
}

/// The same, with the headers from the height `floor` on read, and
/// those under it taken to be settled: nothing, if the state is not
/// after a block of the chain that they make.
fn load_from<B: Backend + 'static>(
	store: &Store,
	state: &State<B>,
	network: Network,
	proofs: Option<Arc<dyn Proofs>>,
	(read, live): (Read, u32),
) -> Result<Option<Loaded>, Error> {
	let (floor, sunk) = match read {
		Read::All => (0, 0),
		Read::Floor(floor) => (floor, 0),
		Read::Sunk(sunk) => (0, sunk),
	};
	let mut chain = Chain::new(network);
	(chain.proofs, chain.trusting, chain.undo) = (proofs, true, state.keep());
	chain.live = live;
	// The chain is over what is kept: the outputs and the names, which
	// are read from the state where they are wanted, and the blocks,
	// which are known to be in the store and are read when they are
	// wanted.
	let stored = Stored::of(store);
	chain.blocks = Some(stored.clone());
	// (With a floor, nothing under it is in mind: not the beginning,
	// and none of the chain until the state says which it is.)
	if floor > 0 {
		let began = chain.began;
		chain.drop_after(&began);
		(chain.floor, chain.below) = (floor, Vec::new());
	}
	// (And of a chain that has applied nothing, with headers settled,
	// those are not: the first header is, which it is at.)
	(chain.sunk, chain.told) = (sunk, sunk);
	let (mut taken, mut strays) = (Vec::new(), 0);
	let from = floor.max(sunk).to_be_bytes();
	store.table(HEADERS_TABLE)?.scan(&from, &mut |key, value| {
		let header = <&[u8; header::BYTES]>::try_from(value).map(Header::from_bytes);
		let header = header.ok().filter(|header| header_key(header) == key);
		match header.and_then(|header| chain.restore(&header).ok()) {
			Some(id) => taken.push(id),
			None => strays += 1,
		}
		true
	})?;
	let bodies = store.table(BODIES_TABLE)?;
	for id in &taken {
		if bodies.value_len(id)?.is_some() {
			chain.known.get_mut(id).ok_or(Code::Fault)?.kept = true;
		}
	}
	// The state, as it was kept: the chain is then at the block that
	// it is after, with no block applied to come to it. One at the
	// beginning is what the chain begins with, which may be outputs
	// of a network's own ([`Network::start`]), or none.
	let snapshot = Arc::new(state.snapshot());
	let (height, id) = snapshot.tip();
	let outputs = Outputs::over(snapshot.next(), snapshot.clone());
	let kept = (outputs, Names::over(snapshot.clone()));
	let state = match height {
		0 => {
			(chain.outputs, chain.names) = kept;
			let something = snapshot.next() > 0 || snapshot.counts().1 > 0;
			something.then_some(0)
		}
		_ => {
			let undo = applied_of(state, height)?;
			let at = (height, id, state.begun());
			// With a floor, what is settled may not be of this chain.
			match (chain.resume(at, kept, undo), floor) {
				(Some(()), _) => Some(height),
				(None, 0) => return Err(Code::StoreCorrupt.into()),
				(None, _) => return Ok(None),
			}
		}
	};
	// The blocks that the store has after that one are applied, as
	// any are: the lowest first, so that a block is applied after the
	// block before it, and one that does not hold is found not to by
	// itself.
	let height = |id: &Digest| chain.header(id).map_or(0, |header| header.height);
	let mut by_height: Vec<Digest> = taken.iter().filter(|id| chain.has(id)).copied().collect();
	by_height.sort_by_key(|id| (height(id), *id));
	for id in &by_height {
		// (Not one of the chain that is kept to already, as all up to
		// the state are, and those after it once they are gone over
		// to: the way on from each is as long as the chain after it,
		// and to look for it from every block of a long chain is to
		// be long in beginning.)
		if chain.kept(id) {
			continue;
		}
		// One that does not hold is forgotten, and is among the bad
		// for that: whichever block it was that was being gone over
		// to when it was found.
		let _ = chain.advance(id);
	}
	let mut bad = chain.forgotten();
	bad.sort();
	bad.dedup();
	chain.trusting = false;
	let held = |id: &&Digest| chain.has(id);
	Ok(Some(Loaded {
		headers: taken.len(),
		bodies: taken.iter().filter(held).count(),
		strays,
		under: floor.max(sunk),
		bad,
		state,
		chain,
	}))
}

#[cfg(test)]
pub(crate) mod test {
	use crate::backend::FileBackend;
	use crate::body::{self, Body};
	use crate::chain::Proofs;
	use crate::chain::{
		AHEAD, Block, COIN, Chain, Change, Invalid, Network, Stored, UNDO, body_of, forget_body,
		load, save_body, save_header, state_of, subsidy,
	};
	use crate::error::Error;
	use crate::hash::{Digest, Domain};
	use crate::header::Header;
	use crate::kept::{self, Kept};
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::outputs::{Outputs, Under};
	use crate::pagereceive;
	use crate::pagestate::{Snapshot, State};
	use crate::pagetest::MemBackend;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{Condition, Policy, Shown, Spend};
	use crate::signature::Secret;
	use crate::store::Store;
	use crate::sync::{Keep, PIECE};
	use crate::target::{Schedule, Target, Work};
	use crate::testing::scratch;
	use crate::tree::Tree;
	use crate::work::{Params, claimed};
	use std::collections::HashSet;
	use std::fs;
	use std::path::{Path, PathBuf};
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex, OnceLock};

	const BEGAN: u64 = 1_000_000;

	/// Proofs for the tests that are checked by the header and the
	/// proof alone, as the chain's are: a block's is what its header
	/// states. Each check is counted: those that the chain makes, and
	/// those that are made apart from it.
	#[derive(Default)]
	pub(crate) struct Stated {
		pub(crate) checks: AtomicUsize,
		pub(crate) apart: AtomicUsize,
	}

	impl Proofs for Stated {
		fn make(
			&self,
			_: &Outputs,
			_: &Names,
			_: &Header,
			_: &[Transaction],
			_: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			None
		}

		fn check(&self, _: &Outputs, _: &Header, header: &Header, _: &Body, proof: &[u8]) -> bool {
			self.checks.fetch_add(1, Ordering::Relaxed);
			proof == header.statement
		}

		fn apart(&self) -> bool {
			true
		}

		fn verify(&self, header: &Header, proof: &[u8]) -> Option<bool> {
			self.apart.fetch_add(1, Ordering::Relaxed);
			Some(proof == header.statement)
		}
	}

	/// Proofs for the tests, which are quick: a block's is a hash of
	/// what it is a proof of, and whoever checks one counts that it
	/// did. One that takes none finds no proof to be one.
	pub(crate) struct Stamped {
		pub(crate) checks: AtomicUsize,
		pub(crate) takes: bool,
		/// Each proof that was made: of a block of which height, and
		/// with which proof of the block before.
		pub(crate) made: Mutex<Vec<(u32, Option<Vec<u8>>)>>,
		/// How many transactions it says that a block is to have, of
		/// those that it is asked about: nothing, and it does not
		/// say. And each time that it was asked: of how many, whether
		/// with one after them, and for how many leaves at the most.
		pub(crate) room: AtomicUsize,
		pub(crate) asked: Mutex<Vec<(usize, bool, usize)>>,
		/// How many outputs a transaction has at the most for there to
		/// be room for it, the first as any other: nothing, and any.
		pub(crate) wide: AtomicUsize,
	}

	impl Stamped {
		pub(crate) fn new(takes: bool) -> Arc<Self> {
			Arc::new(Self {
				checks: AtomicUsize::new(0),
				takes,
				made: Mutex::new(Vec::new()),
				room: AtomicUsize::new(0),
				asked: Mutex::new(Vec::new()),
				wide: AtomicUsize::new(0),
			})
		}

		fn stamp(before: &Header, height: u32, body: &Body) -> Vec<u8> {
			let of = [&before.id()[..], &height.to_le_bytes(), &body.encode()].concat();
			crate::blake3::hash(&of).to_vec()
		}
	}

	impl Proofs for Stamped {
		fn make(
			&self,
			_: &Outputs,
			_: &Names,
			before: &Header,
			body: &[Transaction],
			was: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			let made = (before.height + 1, was.map(<[u8]>::to_vec));
			self.made.lock().unwrap().push(made);
			Some(Self::stamp(before, before.height + 1, &Body::of(body)))
		}

		fn check(
			&self,
			_: &Outputs,
			before: &Header,
			header: &Header,
			body: &Body,
			proof: &[u8],
		) -> bool {
			self.checks.fetch_add(1, Ordering::Relaxed);
			self.takes && proof == Self::stamp(before, header.height, body)
		}

		fn room(
			&self,
			_: &Outputs,
			_: &Names,
			_: &Header,
			pooled: &[Transaction],
			last: Option<&Transaction>,
			most: usize,
		) -> Option<usize> {
			let room = self.room.load(Ordering::Relaxed);
			let asked = (pooled.len(), last.is_some(), most);
			self.asked.lock().unwrap().push(asked);
			let wide = self.wide.load(Ordering::Relaxed);
			if room == 0 && wide == 0 {
				return None;
			}
			let unfit = |transaction: &Transaction| wide > 0 && transaction.outputs.len() > wide;
			let first_unfit = pooled.iter().position(unfit);
			let room = (room > 0).then_some(room);
			[Some(pooled.len()), room, first_unfit]
				.into_iter()
				.flatten()
				.min()
		}

		/// One leaf: and a second, of another size, if the block
		/// has an operation on names, or an input under a policy.
		fn plan(
			&self,
			_: &Outputs,
			_: &Names,
			_: &Header,
			body: &[Transaction],
		) -> Option<Vec<usize>> {
			let parted = |transaction: &Transaction| {
				!transaction.operations.is_empty() || !transaction.policies.is_empty()
			};
			let named = body.iter().any(parted);
			Some([0, 2][..1 + usize::from(named)].to_vec())
		}
	}

	/// A network for the tests: work that is quick, and a target that
	/// one result in eight meets.
	pub(crate) fn network() -> Network {
		Network {
			start: None,
			began: BEGAN,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(3), Target::MOST),
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
				log_cache: 6,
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
			operations: Vec::new(),
			..Transaction::default()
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
			operations: Vec::new(),
			..Transaction::default()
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

	/// Grows `chain` by a block that pays what a block is given, with
	/// the miner's bytes `aux`: its id.
	pub(crate) fn grown_with(chain: &mut Chain, aux: Digest) -> Digest {
		let height = chain.height() + 1;
		let transactions = vec![reward(subsidy(height), height as u8)];
		let mut block = chain.build(transactions, due(height), aux).unwrap();
		assert!(chain.mine(&mut block.header, 0, 10_000));
		assert_eq!(taken(chain, &block), Ok(true));
		block.header.id()
	}

	#[test]
	fn chain_issued() {
		// What the blocks were given in all, over the spans of what each
		// is given.
		use crate::chain::{COIN, GIVEN, issued, subsidy};
		assert_eq!(issued(0), 0);
		assert_eq!(issued(1), u128::from(1500 * COIN));
		let span = GIVEN[0].1;
		let first = u128::from(span) * u128::from(1500 * COIN);
		assert_eq!(issued(span), first);
		assert_eq!(issued(span + 1), first + u128::from(500 * COIN));
		let summed: u128 = (0..=1000).map(|height| u128::from(subsidy(height))).sum();
		assert_eq!(issued(1000), summed);
		assert_eq!(issued(crate::chain::HIGHEST), issued(GIVEN[3].0));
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
		assert_eq!(
			first.state,
			state_of(&Outputs::new().root(), &chain.names.root())
		);
		assert_eq!((chain.best(), chain.height()), (first.id(), 0));
		assert_eq!((chain.at(0), chain.at(1)), (Some(first.id()), None));
		assert_eq!(chain.header(&first.id()), Some(&first));
		assert_eq!(chain.body(&first.id()), Some(Body::default()));
		assert_eq!(chain.work(&first.id()), Some(Work::default()));
		assert_eq!(chain.target_after(&first.id()), Some(Target::of_zeros(3)));
		assert_eq!(chain.target_after(&[1; 32]), None);
		// Another network's is another header.
		let other = Network {
			start: None,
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
		// Its body: what it spent, and what it made, the reward
		// among it.
		let body = chain.body(&third).unwrap();
		assert_eq!(body.spent, spend.spends().collect::<Vec<u64>>());
		assert_eq!(body.made.len(), spend.outputs.len() + 1);
		assert_eq!(body.made[..spend.outputs.len()], spend.outputs);
		// A header's block is said in it: what it does, and the state
		// that it leaves.
		let header = *chain.header(&third).unwrap();
		assert_eq!(
			(header.before, header.height, header.time),
			(second, 3, due(3))
		);
		assert_eq!(
			header.state,
			state_of(&chain.outputs().root(), &chain.names.root())
		);
		// Each block is as much work as its target says, on a chain
		// that is on time: and the chain's work is the sum.
		let one = Target::of_zeros(3).work();
		assert_eq!(chain.work(&first), Some(one));
		assert_eq!(chain.work(&third), Some(one.with(&one).with(&one)));
		// A block that was taken is taken again, with nothing done.
		let body = chain.body(&third).unwrap();
		assert_eq!(chain.take_body(&third, body), Ok(false));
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

	/// A transaction that pays what the block of the height `height`
	/// is given in `count` outputs, each with bytes of its own: a body
	/// of 60 bytes an output, and ten besides.
	fn fanned(height: u32, count: u64) -> Transaction {
		let given = subsidy(height);
		let each = given / count;
		let mut outputs: Vec<Output> = (0..count)
			.map(|at| Output {
				key: key().public().hash(),
				amount: each,
				memo: std::array::from_fn(|byte| (at >> (8 * (byte % 8))) as u8),
			})
			.collect();
		outputs[0].amount += given - each * count;
		Transaction {
			outputs,
			..Transaction::default()
		}
	}

	#[test]
	fn chain_too_large() {
		// A body is 2,000,000 bytes at the most, as bytes are read: and a
		// block of more is neither made nor taken, though nothing else
		// of it is wrong, so that no node has a block of its own that
		// none other would read.
		let chain = Chain::new(network());
		let over = fanned(1, 33_334);
		assert_eq!(
			Body::of(std::slice::from_ref(&over)).len(),
			4 + 4 + 60 * 33_334 + 2
		);
		assert!(Body::of(std::slice::from_ref(&over)).len() > body::MOST);
		assert_eq!(
			chain.build(vec![over.clone()], due(1), [0; 32]).err(),
			Some(Invalid::Large)
		);
		let mut other = Chain::new(network());
		let id = grown(&mut other, vec![reward(subsidy(1), 1)]);
		let mut taking = Chain::new(network());
		assert_eq!(
			taking.take_body(&id, vec![over.clone()]),
			Err(Invalid::Large)
		);
		let bytes = Body::of(std::slice::from_ref(&over)).encode();
		assert!(Body::decode(&bytes).is_none());
	}

	#[test]
	#[ignore]
	fn chain_full() {
		// A block of a body as large as a body may be, all but a few
		// bytes, is made and taken: what a block may have is as many
		// outputs, spends and names as come to that, and no fewer.
		let mut chain = Chain::new(network());
		let full = fanned(1, 33_333);
		let len = Body::of(std::slice::from_ref(&full)).len();
		assert!(len <= body::MOST && body::MOST - len < 60, "{}", len);
		let bytes = Body::of(std::slice::from_ref(&full)).encode();
		assert_eq!(Body::decode(&bytes).map(|body| body.len()), Some(len));
		let block = mined(&chain, vec![full]);
		assert_eq!(taken(&mut chain, &block), Ok(true));
		assert_eq!((chain.height(), chain.outputs().next()), (1, 33_333));
	}

	#[test]
	fn chain_bodies() {
		// What a block's body is held to by the chain: that it spends
		// and makes what its header says, that each position that it
		// spends has an output, and that the state that it leaves is
		// what the header says. One that does not hold leaves all as
		// it was, and is forgotten. That its transactions were signed
		// and held to the rules is not in its body, and is for its
		// proof to show: this chain has no proofs.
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
		// (With a header besides, that is another of the same block:
		// one that says what a body that spends what is not there
		// spends.)
		let mut absent = Body::of(&block.body);
		absent.spent = vec![7];
		let mut forged = block.header;
		let (spends, makes) = absent.hashes();
		forged.body = super::body_of(&spends, &makes);
		assert!(chain.mine(&mut forged, 0, 10_000));
		let forged = chain.take_header(&forged, due(2)).unwrap();
		let mut refused = |id: &Digest, body: Body| {
			let refused = chain.take_body(id, body).unwrap_err();
			assert_eq!(
				(chain.best(), chain.outputs().root(), chain.outputs().next()),
				before
			);
			assert!(chain.body(id).is_none());
			refused
		};
		// Bodies that do not spend and make what the header says:
		// another output, the same amount made otherwise, nothing, or
		// a position spent besides.
		let of = |transactions: &[Transaction]| Body::of(transactions);
		assert_eq!(refused(&id, of(&[reward(given, 3)])), Invalid::Body);
		let split = [reward(given - 1, 2), reward(1, 2)];
		assert_eq!(refused(&id, of(&split)), Invalid::Body);
		assert_eq!(refused(&id, Body::default()), Invalid::Body);
		let mut more = of(&block.body);
		more.spent.push(0);
		assert_eq!(refused(&id, more), Invalid::Body);
		// One whose header says so, but that spends a position that
		// has no output.
		assert_eq!(
			refused(&forged, absent),
			Invalid::Refused(Refused::NotThere)
		);
		// A transaction that is changed after it was signed is the
		// same body, if it spends and makes the same: the chain
		// cannot tell, and its proof would not hold.
		let mut changed = spending(&[(0, given)], vec![paid(given, 9)], 0);
		let body = of(std::slice::from_ref(&changed));
		changed.inputs[0].signature.randomizer[0] ^= 1;
		assert_eq!(of(&[changed]), body);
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
		// Or another reach of the chain than the chain has with it.
		let mut other = chain
			.build(vec![reward(given, 3)], due(3), [0; 32])
			.unwrap();
		assert_eq!(
			other.header.statement,
			super::reached(
				&other.header,
				&{
					let mut after = chain.outputs().clone();
					after.apply(3, given, [0; 32], &other.body).unwrap();
					after
				},
				&chain.names.root()
			)
			.hash()
		);
		other.header.statement[0] ^= 1;
		assert!(chain.mine(&mut other.header, 0, 10_000));
		assert_eq!(taken(&mut chain, &other), Err(Invalid::Statement));
		assert_eq!((chain.best(), chain.outputs().next()), (id, 2));
		// A block that would be refused is not built.
		assert_eq!(
			chain
				.build(vec![reward(given + 1, 3)], due(3), [0; 32])
				.err(),
			Some(Invalid::Refused(Refused::Amounts))
		);
		// Nor is one whose signatures do not hold.
		let mut unsigned = spending(&[(0, given)], vec![paid(given, 9)], 0);
		unsigned.inputs[0].signature.randomizer[0] ^= 1;
		assert_eq!(
			chain.build(vec![unsigned], due(3), [0; 32]).err(),
			Some(Invalid::Refused(Refused::Unsigned))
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

	/// A store for the test `test`, new, with a state beside it at the
	/// beginning of the chain, and where they are.
	fn store(test: &str) -> (Store, Kept<FileBackend>, PathBuf) {
		let dir = scratch(test);
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let store = Store::open(&dir.join("store")).unwrap();
		(store, reopened(&dir, UNDO), dir)
	}

	/// The state in `dir`, opened again, with a window of `keep` blocks.
	fn reopened(dir: &Path, keep: usize) -> Kept<FileBackend> {
		kept::open(dir, network().beginning().id(), keep).unwrap()
	}

	/// Keeps `changes` in `kept`, as the thread that writes does.
	fn keep_all(kept: &mut Kept<FileBackend>, changes: Vec<Change>) -> Result<(), Error> {
		kept.keep(changes.into_iter().map(Keep::State).collect())
	}

	#[test]
	fn chain_kept() {
		// A chain is read from a store as it was put there: with a
		// branch that is not kept to, and blocks that wait.
		let given = 1500 * COIN;
		let (mut store, kept, dir) = store("chain_kept");
		let empty = load(&store, kept.state(), network(), None).unwrap();
		assert_eq!((empty.headers, empty.bodies, empty.strays), (0, 0, 0));
		assert_eq!(empty.chain.best(), network().beginning().id());
		// (A chain that was read has the store to read from, for as
		// long as there is the chain.)
		drop(empty);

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
			save_body(&mut txn, &block.header.id(), &Body::of(&block.body)).unwrap();
		}
		txn.commit().unwrap();
		drop(store);
		let mut store = Store::open(&dir.join("store")).unwrap();
		let loaded = load(&store, kept.state(), network(), None).unwrap();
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
		// Transactions that are not the block's: with the fourth
		// block's not its own, the chain is as far as the third. And
		// what is no block at all, of a header that is not on the way
		// to the chain: which is not read, and so is not found out,
		// until it is wanted.
		let side = other[0].header.id();
		txn.put(super::BODIES_TABLE, &side, b"not a block").unwrap();
		save_body(
			&mut txn,
			&blocks[3].header.id(),
			&Body::of(&[reward(given, 5)]),
		)
		.unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, kept.state(), network(), None).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (6, 4, 2));
		let bad = [blocks[3].header.id()];
		assert_eq!(loaded.bad, bad);
		assert_eq!(
			(loaded.chain.height(), loaded.chain.best()),
			(3, blocks[2].header.id())
		);
		assert!(loaded.chain.has(&side) && loaded.chain.body(&side).is_none());
		assert_eq!(loaded.chain.block(&side), Some(b"not a block".to_vec()));
		let elsewhere = Network {
			start: None,
			named: [1; 32],
			..network()
		};
		// A node of another network is refused the store: it is not
		// to go on from this chain, or to write its own beside it.
		let refused = load(&store, kept.state(), elsewhere, None).map(|_| ());
		assert_eq!(
			refused.map_err(|err| err.code()),
			Err(crate::error::Code::StoreNetwork)
		);
		// What is bad is taken out, and is then bad no longer.
		let mut txn = store.begin();
		for id in &bad {
			forget_body(&mut txn, id).unwrap();
		}
		txn.commit().unwrap();
		let loaded = load(&store, kept.state(), network(), None).unwrap();
		assert!(loaded.bad.is_empty());
		assert_eq!((loaded.bodies, loaded.chain.height()), (4, 3));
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
	fn chain_ways() {
		// The blocks that are wanted of every chain of more work than
		// the one that is kept to: the chain of the most work first.
		let given = 1500 * COIN;
		let (mut ours, mut long, mut short) = (
			Chain::new(network()),
			Chain::new(network()),
			Chain::new(network()),
		);
		let none = HashSet::new();
		assert!(ours.ways(4, &none).is_empty());
		let made = |chain: &mut Chain, memos: std::ops::RangeInclusive<u8>| -> Vec<Block> {
			memos
				.map(|memo| {
					let block = mined(chain, vec![reward(given, memo)]);
					taken(chain, &block).unwrap();
					block
				})
				.collect()
		};
		let (long, short) = (made(&mut long, 1..=5), made(&mut short, 101..=102));
		let id = |block: &Block| block.header.id();
		let (longs, shorts): (Vec<Digest>, Vec<Digest>) = (
			long.iter().map(id).collect(),
			short.iter().map(id).collect(),
		);
		for block in long.iter().chain(&short) {
			ours.take_header(&block.header, due(6)).unwrap();
		}
		assert_eq!(ours.ways(8, &none), [longs.clone(), shorts.clone()]);
		assert_eq!(ours.ways(3, &none), [longs[..3].to_vec(), shorts.clone()]);
		assert_eq!(ours.wanted(8, &none), longs);
		// With a header of the one spurned, the other is all that is
		// wanted: and what is had of it is wanted no longer.
		let spurned = HashSet::from([longs[0]]);
		assert_eq!(ours.ways(8, &spurned), std::slice::from_ref(&shorts));
		assert_eq!(ours.take_body(&shorts[0], short[0].body.clone()), Ok(true));
		assert_eq!(ours.ways(8, &none), [longs.clone(), shorts[1..].to_vec()]);
		// A chain that leaves another at a block that is not had is
		// not wanted until that block is.
		let mut forked = Chain::new(network());
		for block in &long[..2] {
			taken(&mut forked, block).unwrap();
		}
		let fork = made(&mut forked, 201..=204);
		for block in &fork {
			ours.take_header(&block.header, due(6)).unwrap();
		}
		assert_eq!(ours.ways(8, &none).len(), 2);
	}

	#[test]
	fn chain_proofs() {
		// A chain whose blocks are to have proofs takes none without
		// one that holds: and checks each once, however often the
		// block is applied.
		let given = 1500 * COIN;
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let (mut ours, mut theirs) = (proven(), proven());
		assert!(ours.proofs().is_some() && Chain::new(network()).proofs().is_none());
		let proof_of = |chain: &Chain, block: &Block| {
			let before = chain.header(&block.header.before).unwrap();
			stamped
				.make(chain.outputs(), chain.names(), before, &block.body, None)
				.unwrap()
		};
		let own = mined(&ours, vec![reward(given, 1)]);
		let id = ours.take_header(&own.header, due(1)).unwrap();
		// With no proof, with one of another block, and with its own.
		assert_eq!(ours.take_body(&id, own.body.clone()), Err(Invalid::Proof));
		assert_eq!(ours.forgotten(), [id]);
		assert_eq!(
			ours.take_block(&id, own.body.clone(), vec![7; 32]),
			Err(Invalid::Proof)
		);
		assert_eq!(
			(ours.height(), ours.body(&id), ours.block(&id)),
			(0, None, None)
		);
		let proof = proof_of(&ours, &own);
		assert_eq!(
			ours.take_block(&id, own.body.clone(), proof.clone()),
			Ok(true)
		);
		assert_eq!(stamped.checks.swap(0, Ordering::Relaxed), 3);
		// A block is sent and kept with its proof, and taken so.
		let packed = ours.block(&id).unwrap();
		assert_eq!(packed, body::pack(&Body::of(&own.body), &proof));
		assert_eq!(ours.proof(&id), Some(proof.clone()));
		assert_eq!(
			(ours.proof(&[9; 32]), ours.proof(&ours.at(0).unwrap())),
			(None, None)
		);
		assert_eq!(ours.block(&[9; 32]), None);
		let mut other = proven();
		other.take_header(&own.header, due(1)).unwrap();
		assert_eq!(other.take_packed(&id, b"no"), Err(Invalid::Malformed));
		assert_eq!(other.take_packed(&[9; 32], &packed), Err(Invalid::NoHeader));
		assert_eq!(other.take_packed(&id, &packed), Ok(true));
		assert_eq!(stamped.checks.swap(0, Ordering::Relaxed), 1);

		// Another branch, of two blocks: ours is taken back and theirs
		// applied, the second of which has a proof that does not hold.
		// Ours is put back, and its proof is not checked again.
		let first = mined(&theirs, vec![reward(given, 2)]);
		let first_id = theirs.take_header(&first.header, due(1)).unwrap();
		let first_proof = proof_of(&theirs, &first);
		theirs
			.take_block(&first_id, first.body.clone(), first_proof.clone())
			.unwrap();
		let second = mined(&theirs, vec![reward(given, 3)]);
		let second_proof = proof_of(&theirs, &second);
		stamped.checks.store(0, Ordering::Relaxed);
		for block in [&first, &second] {
			ours.take_header(&block.header, due(2)).unwrap();
		}
		let second_id = second.header.id();
		assert_eq!(
			ours.take_block(&first_id, first.body.clone(), first_proof),
			Ok(false)
		);
		assert_eq!(
			ours.take_block(&second_id, second.body.clone(), vec![1]),
			Err(Invalid::Proof)
		);
		assert_eq!(
			(ours.best(), stamped.checks.swap(0, Ordering::Relaxed)),
			(id, 2)
		);
		// With the proof that is its own, theirs is the chain: and of
		// its first block, which was checked, the proof is not checked
		// again.
		assert_eq!(
			ours.take_block(&second_id, second.body.clone(), second_proof),
			Ok(true)
		);
		assert_eq!(
			(ours.best(), stamped.checks.swap(0, Ordering::Relaxed)),
			(second_id, 1)
		);

		// What is kept is read again with no proof checked: but a
		// block that was kept with none is not taken.
		let (mut store, kept, dir) = store("chain_proofs");
		let mut txn = store.begin();
		for block in [&own, &first, &second] {
			save_header(&mut txn, &block.header).unwrap();
			super::save_encoded(
				&mut txn,
				&block.header.id(),
				&ours.block(&block.header.id()).unwrap(),
			)
			.unwrap();
		}
		txn.commit().unwrap();
		let loaded = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!((loaded.chain.best(), loaded.bodies), (second_id, 3));
		assert_eq!(stamped.checks.load(Ordering::Relaxed), 0);
		assert!(loaded.bad.is_empty());
		let mut txn = store.begin();
		save_body(&mut txn, &second_id, &Body::of(&second.body)).unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!((loaded.chain.height(), loaded.bad), (1, vec![second_id]));
		// And one that takes no proof takes no block.
		let mut wary = Chain::new(network()).proven_by(Stamped::new(false));
		wary.take_header(&own.header, due(1)).unwrap();
		assert_eq!(
			wary.take_block(&id, own.body.clone(), proof),
			Err(Invalid::Proof)
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_begun() {
		// A node that has applied nothing begins from a block, with
		// the outputs after it: by the block's proof, which is the
		// chain's, and with no block before it applied.
		let given = 1500 * COIN;
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let mut theirs = proven();
		let (mut blocks, mut snapshots) = (Vec::new(), Vec::new());
		let grow = |theirs: &mut Chain, memo: u8| {
			let block = mined(theirs, vec![reward(given, memo)]);
			let id = theirs.take_header(&block.header, due(8)).unwrap();
			let before = *theirs.header(&block.header.before).unwrap();
			let proof = stamped
				.make(theirs.outputs(), theirs.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(theirs.take_block(&id, block.body.clone(), proof), Ok(true));
			(block, theirs.snapshot())
		};
		for memo in 1..=4 {
			let (block, snapshot) = grow(&mut theirs, memo);
			blocks.push(block);
			snapshots.push(snapshot);
		}
		let fourth = blocks[3].header.id();
		assert_eq!(theirs.snapshot(), theirs.outputs().to_bytes());
		let outputs = |at: usize| Outputs::from_bytes(&snapshots[at]).unwrap();
		let mut ours = proven();
		assert!(ours.fresh());
		for block in &blocks {
			ours.take_header(&block.header, due(8)).unwrap();
		}
		// Not from a header that is not known; nor without the block,
		// which has the proof; nor with outputs that are not those
		// after it.
		assert_eq!(ours.begin_at(&[9; 32], outputs(3)), Err(Invalid::NoHeader));
		assert_eq!(ours.begin_at(&fourth, outputs(3)), Err(Invalid::Proof));
		assert_eq!(
			ours.take_packed(&fourth, &theirs.block(&fourth).unwrap()),
			Ok(false)
		);
		assert_eq!(ours.begin_at(&fourth, outputs(2)), Err(Invalid::Statement));
		assert_eq!(
			ours.begin_at(&fourth, Outputs::new()),
			Err(Invalid::Statement)
		);
		assert!(ours.fresh());
		stamped.checks.store(0, Ordering::Relaxed);
		assert_eq!(ours.begin_at(&fourth, outputs(3)), Ok(()));
		// One proof was checked, and no block applied: and the chain
		// is at that block, with the headers before it.
		assert_eq!(stamped.checks.load(Ordering::Relaxed), 1);
		assert_eq!((ours.height(), ours.base(), ours.best()), (4, 4, fourth));
		assert!(!ours.fresh());
		for height in 0..=5 {
			assert_eq!(ours.at(height), theirs.at(height), "height {}", height);
		}
		assert_eq!(ours.outputs().root(), theirs.outputs().root());
		assert!(ours.body(&blocks[1].header.id()).is_none());
		assert_eq!(ours.begin_at(&fourth, outputs(3)), Err(Invalid::Begun));
		assert!(ours.wanted(8, &HashSet::new()).is_empty());
		assert_eq!(ours.heaviest(&HashSet::new()), None);
		// It goes on from there as any chain does.
		let (fifth, _) = grow(&mut theirs, 5);
		let id = ours.take_header(&fifth.header, due(8)).unwrap();
		assert_eq!(ours.take_packed(&id, &theirs.block(&id).unwrap()), Ok(true));
		assert_eq!((ours.height(), ours.base(), ours.best()), (5, 4, id));
		assert_eq!(ours.outputs().root(), theirs.outputs().root());

		// A chain that parted before the block that the node began
		// from is not gone over to, though it is of more work.
		let mut others = Chain::new(network());
		let branch: Vec<Block> = (0..7)
			.map(|memo| {
				let block = mined(&others, vec![reward(given, 100 + memo)]);
				assert_eq!(taken(&mut others, &block), Ok(true));
				block
			})
			.collect();
		for block in &branch {
			let id = ours.take_header(&block.header, due(8)).unwrap();
			assert_eq!(ours.take_body(&id, block.body.clone()), Ok(false));
		}
		assert!(ours.work(&branch[6].header.id()) > ours.work(&ours.best()));
		// The header of the most work that is known is that chain's:
		// and with one of its headers spurned, there is none of more
		// work than the chain that is kept to.
		let last = branch[6].header.id();
		assert_eq!(ours.heaviest(&HashSet::new()), Some((last, 7)));
		let spurned = HashSet::from([branch[5].header.id()]);
		assert_eq!(ours.heaviest(&spurned), None);
		assert_eq!((ours.height(), ours.best()), (5, id));

		// It may begin again, from a block of a chain of more work:
		// and from no other.
		let mut rivals = proven();
		let mut rival = Vec::new();
		for memo in 50..57 {
			rival.push(grow(&mut rivals, memo).0);
		}
		let mut again = proven();
		for block in blocks.iter().chain(&rival) {
			again.take_header(&block.header, due(8)).unwrap();
		}
		let (sixth, seventh) = (rival[5].header.id(), rival[6].header.id());
		assert!(again.begins_at(&fourth) && again.begins_at(&seventh));
		assert!(!again.begins_at(&[9; 32]));
		again
			.take_packed(&fourth, &theirs.block(&fourth).unwrap())
			.unwrap();
		assert_eq!(again.begin_at(&fourth, outputs(3)), Ok(()));
		// From any block of the other chain, which leads to more
		// work: and from none of its own.
		for block in &rival {
			assert!(again.begins_at(&block.header.id()));
		}
		assert!(!again.begins_at(&fourth) && !again.begins_at(&blocks[1].header.id()));
		assert_eq!((again.begun(), again.base()), (4, 4));
		assert_eq!(again.heaviest(&HashSet::new()), Some((seventh, 7)));
		assert_eq!(
			again.take_packed(&seventh, &rivals.block(&seventh).unwrap()),
			Ok(false)
		);
		assert_eq!(
			again.begin_at(&seventh, outputs(3)),
			Err(Invalid::Statement)
		);
		assert_eq!((again.height(), again.best()), (4, fourth));
		let after = Outputs::from_bytes(&rivals.snapshot()).unwrap();
		assert_eq!(again.begin_at(&seventh, after), Ok(()));
		assert_eq!(
			(again.height(), again.base(), again.best()),
			(7, 7, seventh)
		);
		assert_eq!((again.at(4), again.at(6)), (rivals.at(4), Some(sixth)));
		assert_eq!(again.outputs().root(), rivals.outputs().root());
		assert_eq!(again.heaviest(&HashSet::new()), None);
		// The one it has is not begun from again: nor is the chain
		// that it left, which leads to no more work than it has.
		assert!(!again.begins_at(&seventh) && !again.begins_at(&sixth));
		assert!(!again.begins_at(&fourth) && !again.begins_at(&blocks[0].header.id()));
		assert_eq!((again.begun(), again.base()), (7, 7));

		// One that takes no proof begins from none: and with no proofs
		// at all, there is nothing to begin by.
		let mut wary = Chain::new(network()).proven_by(Stamped::new(false));
		let mut plain = Chain::new(network());
		for chain in [&mut wary, &mut plain] {
			for block in &blocks {
				chain.take_header(&block.header, due(8)).unwrap();
			}
			chain
				.take_packed(&fourth, &theirs.block(&fourth).unwrap())
				.unwrap();
			assert_eq!(chain.begin_at(&fourth, outputs(3)), Err(Invalid::Proof));
		}

		// What it began from is kept, and read again: the headers,
		// the block that it began from and those after, and the
		// outputs.
		let (mut store, mut kept, dir) = store("chain_begun");
		let mut txn = store.begin();
		for block in blocks.iter().chain([&fifth]) {
			save_header(&mut txn, &block.header).unwrap();
		}
		for kept in [fourth, id] {
			super::save_encoded(&mut txn, &kept, &ours.block(&kept).unwrap()).unwrap();
		}
		txn.commit().unwrap();
		// And the state, as it became when the chain began from the
		// fourth block and when it took the fifth.
		let changes = ours.changes();
		assert_eq!(changes.len(), 2);
		assert!(changes[0].anew && !changes[1].anew);
		assert_eq!((changes[0].to, changes[0].height), (fourth, 4));
		assert_eq!(changes[0].records.len(), 4);
		assert_eq!(changes[0].undo, None);
		keep_all(&mut kept, changes.clone()).unwrap();
		assert_eq!(kept.state().begun(), 4);
		stamped.checks.store(0, Ordering::Relaxed);
		let loaded = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (5, 2, 0));
		assert!(loaded.bad.is_empty());
		assert_eq!(
			(
				loaded.chain.height(),
				loaded.chain.base(),
				loaded.chain.best()
			),
			(5, 4, id)
		);
		// And with what takes back fewer blocks than it has after
		// that one: it began from where it did, all the same.
		drop(kept);
		let short = reopened(&dir, 0);
		let short = load(&store, short.state(), network(), Some(stamped.clone())).unwrap();
		let short = short.chain;
		assert_eq!((short.height(), short.base(), short.begun()), (5, 5, 4));
		assert_eq!(loaded.chain.begun(), 4);
		assert_eq!(loaded.chain.outputs().root(), theirs.outputs().root());
		assert_eq!(stamped.checks.load(Ordering::Relaxed), 0);
		drop((short, loaded));
		// A node that begins anew from another block has nothing kept
		// of the state that it had: what is written is all of the
		// state after that one.
		let mut kept = reopened(&dir, UNDO);
		let mut anew = changes[0].clone();
		anew.records.truncate(1);
		keep_all(&mut kept, vec![anew]).unwrap();
		let state = kept.state();
		assert_eq!((state.tip(), state.oldest()), ((4, fourth), None));
		assert_eq!(kept.snapshot().counts(), (1, 0));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_undo() {
		// What takes back a block is kept for so many blocks, and no
		// more: the lowest that the chain can go back to is its base.
		// The outputs as they were after each block from there are to
		// be had.
		let given = 1500 * COIN;
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			assert_eq!(taken(chain, &block), Ok(true));
			block
		};
		let mut chain = Chain::new(network());
		let mut snapshots = vec![chain.snapshot()];
		let mut blocks = Vec::new();
		for memo in 1..=6 {
			blocks.push(grow(&mut chain, memo));
			snapshots.push(chain.snapshot());
		}
		assert_eq!((chain.height(), chain.base(), chain.begun()), (6, 0, 0));
		let ids: Vec<Digest> = (0..=6).map(|height| chain.at(height).unwrap()).collect();
		for (id, snapshot) in ids.iter().zip(&snapshots) {
			assert_eq!(chain.snapshot_at(id).as_ref(), Some(snapshot));
		}
		assert_eq!(chain.snapshot_at(&[9; 32]), None);
		assert_eq!(snapshots[0], Outputs::new().to_bytes());
		// With what takes back two: the chain is the same chain, and
		// goes back to the fourth block and no lower.
		chain.keep_undo(2);
		assert_eq!((chain.height(), chain.base(), chain.begun()), (6, 4, 0));
		for (height, id) in ids.iter().enumerate() {
			assert_eq!(chain.at(height as u32), Some(*id));
			let had = chain.snapshot_at(id);
			assert_eq!(had.as_ref(), (height >= 4).then_some(&snapshots[height]));
			assert!(chain.body(id).is_some() && !chain.fresh());
		}
		blocks.push(grow(&mut chain, 7));
		assert_eq!((chain.height(), chain.base()), (7, 5));
		// A chain of more work that parted at the base is gone over
		// to, by taking blocks back.
		let follow = |blocks: &[Block]| {
			let mut other = Chain::new(network());
			for block in blocks {
				assert_eq!(taken(&mut other, block), Ok(true));
			}
			other
		};
		let take = |chain: &mut Chain, block: &Block| {
			let id = chain.take_header(&block.header, due(12)).unwrap();
			chain.take_body(&id, block.body.clone())
		};
		let mut other = follow(&blocks[..5]);
		let near: Vec<Block> = (60..63).map(|memo| grow(&mut other, memo)).collect();
		assert_eq!(take(&mut chain, &near[0]), Ok(false));
		assert_eq!(chain.parted(&near[0].header.id()), Some(5));
		assert_eq!(take(&mut chain, &near[1]), Ok(false));
		assert_eq!(take(&mut chain, &near[2]), Ok(true));
		assert_eq!((chain.height(), chain.base()), (8, 6));
		assert_eq!(chain.best(), other.best());
		assert_eq!(chain.outputs().root(), other.outputs().root());
		assert_eq!(
			chain.snapshot_at(&chain.at(6).unwrap()),
			other.snapshot_at(&other.at(6).unwrap())
		);
		// One that parted before the base is not: the chain has not
		// what takes it back so far. It is one that the chain may
		// begin from.
		let mut other = follow(&blocks[..3]);
		let far: Vec<Block> = (80..90).map(|memo| grow(&mut other, memo)).collect();
		let was = chain.best();
		for block in &far {
			assert_eq!(take(&mut chain, block), Ok(false));
		}
		let last = far[9].header.id();
		assert!(chain.work(&last) > chain.work(&was));
		assert_eq!((chain.best(), chain.height(), chain.base()), (was, 8, 6));
		assert_eq!(chain.heaviest(&HashSet::new()), Some((last, 13)));
		assert_eq!(
			(chain.parted(&last), chain.parted(&was)),
			(Some(3), Some(8))
		);
		assert_eq!(chain.parted(&[9; 32]), None);
		assert!(chain.begins_at(&last) && chain.begins_at(&far[0].header.id()));
		assert!(!chain.begins_at(&was) && !chain.begins_at(&ids[2]));
		// The header at a height, of the chain of a header.
		assert_eq!(chain.ancestor(&last, 13), Some(last));
		assert_eq!(chain.ancestor(&last, 8), Some(far[4].header.id()));
		assert_eq!(chain.ancestor(&last, 3), Some(ids[3]));
		assert_eq!(chain.ancestor(&last, 0), Some(ids[0]));
		assert_eq!(chain.ancestor(&was, 3), Some(ids[3]));
		assert_eq!(
			(chain.ancestor(&last, 14), chain.ancestor(&[9; 32], 0)),
			(None, None)
		);
		// With what takes back none, nothing is gone back to.
		chain.keep_undo(0);
		assert_eq!((chain.height(), chain.base()), (8, 8));
		assert!(chain.snapshot_at(&was).is_some());
		assert!(chain.snapshot_at(&chain.at(7).unwrap()).is_none());
	}

	#[test]
	fn chain_state() {
		// What becomes of the state is kept as the chain goes: and a
		// chain is read at the block that the state is after, with no
		// block applied again. It goes on from there, and back.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_state");
		let mut ours = Chain::new(network());
		let mut blocks = Vec::new();
		for memo in 1..=3 {
			blocks.push(mined(&ours, vec![reward(given, memo)]));
			assert_eq!(taken(&mut ours, &blocks[memo as usize - 1]), Ok(true));
		}
		let spend = spending(&[(1, given)], vec![paid(given, 9)], 0);
		blocks.push(mined(&ours, vec![spend, reward(given, 4)]));
		assert_eq!(taken(&mut ours, &blocks[3]), Ok(true));
		// A change for each block: from the block before to it, with
		// the outputs that are others than they were, and what takes
		// the block back.
		let changes = ours.changes();
		assert_eq!(changes.len(), 4);
		assert!(ours.changes().is_empty());
		assert_eq!(changes[0].from, network().beginning().id());
		let last = &changes[3];
		let ends = (blocks[2].header.id(), blocks[3].header.id());
		assert_eq!((last.from, last.to, last.height), (ends.0, ends.1, 4));
		assert_eq!((last.next, last.anew), (5, false));
		assert!(last.records.contains(&(1, None)));
		let made: Vec<u64> = last
			.records
			.iter()
			.filter(|(_, record)| record.is_some())
			.map(|(position, _)| *position)
			.collect();
		assert_eq!(made, [3, 4]);
		assert_eq!(last.records[1].1, ours.outputs().record(3));
		let undo = last.undo.as_ref().unwrap();
		assert_eq!((undo.0.len(), undo.0[0].0, undo.1), (1, 1, 3));

		// Kept, with the headers and no block: and read.
		let mut txn = store.begin();
		for block in &blocks {
			save_header(&mut txn, &block.header).unwrap();
		}
		txn.commit().unwrap();
		keep_all(&mut kept, changes.clone()).unwrap();
		// A change that is not the one after what is kept is not
		// written.
		let root = kept.state().root();
		assert!(keep_all(&mut kept, vec![changes[1].clone()]).is_err());
		assert_eq!((kept.state().root(), kept.state().tip().1), (root, ends.1));
		let same = |read: &Chain, ours: &Chain| {
			assert_eq!((read.height(), read.best()), (ours.height(), ours.best()));
			let (had, have) = (read.outputs(), ours.outputs());
			assert_eq!((had.root(), had.next()), (have.root(), have.next()));
			for position in 0..have.next() + 1 {
				assert_eq!(had.record(position), have.record(position));
				assert_eq!(had.beside(position), have.beside(position));
			}
		};
		let loaded = load(&store, kept.state(), network(), None).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (4, 0, 0));
		assert_eq!(loaded.state, Some(4));
		let mut read = loaded.chain;
		same(&read, &ours);
		assert_eq!((read.base(), read.begun()), (0, 0));
		assert!(read.changes().is_empty());
		// One that keeps what takes back fewer blocks goes back no
		// further than those.
		drop(kept);
		let kept_short = reopened(&dir, 3);
		let short = load(&store, kept_short.state(), network(), None).unwrap();
		drop(kept_short);
		same(&short.chain, &ours);
		assert_eq!(short.chain.base(), 1);
		let mut kept = reopened(&dir, UNDO);

		// It goes on from there.
		let fifth = mined(&read, vec![reward(given, 5)]);
		assert_eq!(taken(&mut read, &fifth), Ok(true));
		assert_eq!(taken(&mut ours, &fifth), Ok(true));
		same(&read, &ours);
		// And back: to a branch of more work that parted after the
		// second block, by taking back three that were applied before
		// the chain was read.
		let mut other = Chain::new(network());
		for block in &blocks[..2] {
			assert_eq!(taken(&mut other, block), Ok(true));
		}
		let mut branch = Vec::new();
		for memo in 60..64 {
			branch.push(mined(&other, vec![reward(given, memo)]));
			assert_eq!(taken(&mut other, &branch[memo as usize - 60]), Ok(true));
		}
		for (at, block) in branch.iter().enumerate() {
			let id = read.take_header(&block.header, due(8)).unwrap();
			assert_eq!(read.take_body(&id, block.body.clone()), Ok(at == 3));
		}
		same(&read, &other);
		// Three blocks taken back, each a change with nothing to take
		// it back by, and four applied: after the one that went on.
		let changes = read.changes();
		assert_eq!(changes.len(), 1 + 3 + 4);
		let backs: Vec<bool> = changes.iter().map(|change| change.undo.is_none()).collect();
		assert_eq!(backs, [false, true, true, true, false, false, false, false]);
		assert_eq!(
			(changes[3].to, changes[3].height),
			(blocks[1].header.id(), 2)
		);
		// Kept in their turn, and read: the chain is the other.
		let mut txn = store.begin();
		for block in branch.iter().chain([&fifth]) {
			save_header(&mut txn, &block.header).unwrap();
		}
		txn.commit().unwrap();
		keep_all(&mut kept, changes).unwrap();
		let again = load(&store, kept.state(), network(), None).unwrap().chain;
		same(&again, &other);
		// What takes back the blocks that it has is what is kept: the
		// six of this chain, and none of the one that was left.
		let state = kept.state();
		assert_eq!(state.oldest(), Some(1));
		for height in 1..=6 {
			let undo = state.undo_record(height).unwrap().unwrap();
			assert_eq!(Some(undo.id), other.at(height));
		}
		assert!(state.undo_record(7).unwrap().is_none());
		assert_eq!(kept.snapshot().counts().0, 6);

		// A state that is not the state after its block is none: no
		// chain is read from it.
		let none = |height: u32, id: Digest| {
			let state = State::create(MemBackend::new(), UNDO, height, id).unwrap();
			load(&store, &state, network(), None).is_err()
		};
		assert!(none(6, other.best()));
		assert!(none(6, blocks[3].header.id()));
		assert!(none(4, blocks[3].header.id()));
		assert!(none(4, [9; 32]));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_staged() {
		// Outputs that come piece by piece are kept beside the state
		// that a node has, and are the state when it begins from them:
		// with none of them in mind.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_staged");
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let mut theirs = proven();
		let mut blocks = Vec::new();
		let grow = |theirs: &mut Chain, transactions: Vec<Transaction>| {
			let block = mined(theirs, transactions);
			let id = theirs.take_header(&block.header, due(12)).unwrap();
			let before = *theirs.header(&block.header.before).unwrap();
			let proof = stamped
				.make(theirs.outputs(), theirs.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(theirs.take_block(&id, block.body.clone(), proof), Ok(true));
			(block, theirs.outputs().clone())
		};
		let mut after = Vec::new();
		for memo in 1..=3 {
			let (block, outputs) = grow(&mut theirs, vec![reward(given, memo)]);
			blocks.push(block);
			after.push(outputs);
		}
		let spend = spending(&[(1, given)], vec![paid(given, 9)], 0);
		for transactions in [vec![spend, reward(given, 4)], vec![reward(given, 5)]] {
			let (block, outputs) = grow(&mut theirs, transactions);
			blocks.push(block);
			after.push(outputs);
		}
		// The outputs after each block that the chain can go back to
		// are in view: as they were then.
		let id = |at: usize| blocks[at].header.id();
		for (at, outputs) in after.iter().enumerate() {
			let (view, names) = theirs.view_at(&id(at)).unwrap();
			assert_eq!((view.root(), view.next()), (outputs.root(), outputs.next()));
			assert_eq!(view.records(), outputs.records());
			assert_eq!(view.nodes(), outputs.nodes());
			// And the block's header states them, and no others: with
			// no names, as there are none.
			let none = names.root();
			assert_eq!(none, Names::new().root());
			assert!(theirs.states(&id(at), view.next(), &view.root(), &none));
			assert!(!theirs.states(&id(at), view.next() + 1, &view.root(), &none));
			assert!(!theirs.states(&id(at), view.next(), &[9; 32], &none));
			assert!(!theirs.states(&id(at), view.next(), &view.root(), &[9; 32]));
			let other = (at + 1) % blocks.len();
			assert!(!theirs.states(&id(other), view.next(), &view.root(), &none));
		}
		assert!(theirs.view_at(&[9; 32]).is_none());
		let none = Names::new().root();
		assert!(!theirs.states(&[9; 32], 0, &Outputs::new().root(), &none));
		let (first, _) = theirs.view_at(&theirs.at(0).unwrap()).unwrap();
		assert_eq!((first.next(), first.root()), (0, Outputs::new().root()));
		let mut short = proven();
		for block in &blocks {
			let id = short.take_header(&block.header, due(12)).unwrap();
			short.take_packed(&id, &theirs.block(&id).unwrap()).unwrap();
		}
		short.keep_undo(2);
		assert!(short.view_at(&id(1)).is_none() && short.view_at(&id(2)).is_some());

		// A node with a store, that knows the headers: what comes of
		// the state after a block is kept beside the state that it
		// has, some at a time.
		let mut ours = proven();
		let mut txn = store.begin();
		for block in &blocks {
			ours.take_header(&block.header, due(12)).unwrap();
			save_header(&mut txn, &block.header).unwrap();
		}
		txn.commit().unwrap();
		let (third, fourth) = (&after[2], &after[3]);
		// As it comes: what is wanted, the roots of the pieces, and then
		// each piece.
		let came = |outputs: &Outputs, at: usize| {
			let target = pagereceive::Target {
				height: at as u32 + 1,
				id: id(at),
				next: outputs.next(),
				outputs: outputs.root(),
				names: none,
			};
			let empty = Tree::new(PIECE, Domain::Outputs).root();
			let pieces = outputs.next().div_ceil(1 << PIECE);
			let root = |piece: u64| outputs.node(PIECE, piece).unwrap_or(empty);
			let roots = (0..pieces).map(root).collect();
			let mut keeps = vec![Keep::Want(target, roots, Vec::new())];
			for piece in 0..pieces {
				let first = piece << PIECE;
				let records = outputs.range(first, first + (1 << PIECE));
				if !records.is_empty() {
					keeps.push(Keep::Piece(piece as u32, records));
				}
			}
			keeps
		};
		let whole = |kept: &Kept<FileBackend>| {
			let (Some((at, under, naming)), _) = kept.coming() else {
				panic!("a state that came whole");
			};
			(at, under, naming)
		};
		kept.keep(came(third, 2)).unwrap();
		let (at, under, _) = whole(&kept);
		assert_eq!(at, id(2));
		let over = Outputs::over(third.next(), under);
		assert_eq!(
			(over.root(), over.records()),
			(third.root(), third.records())
		);
		// The state that the node has is not that: it has none.
		let snapshot = kept.snapshot();
		assert_eq!((snapshot.record(0), snapshot.next()), (None, 0));
		drop(snapshot);
		// They are not the outputs after the fourth block, and the
		// chain begins from nothing of them: they are let go, and
		// others kept.
		let packed = theirs.block(&id(3)).unwrap();
		assert_eq!(ours.take_packed(&id(3), &packed), Ok(false));
		assert_eq!(
			ours.begin_over(&id(3), (over, Names::new())),
			Err(Invalid::Statement)
		);
		assert!(ours.fresh() && ours.changes().is_empty());
		kept.keep(vec![Keep::Unstage]).unwrap();
		assert!(kept.coming().0.is_none());
		assert!(!dir.join(kept::COMING_FILE).exists());
		kept.keep(came(fourth, 3)).unwrap();
		let (at, under, naming) = whole(&kept);
		assert_eq!(at, id(3));
		let over = Outputs::over(fourth.next(), under);
		assert_eq!(over.in_mind(), 0);
		let names = Names::over(naming);
		assert_eq!(ours.begin_over(&id(3), (over, names)), Ok(()));
		assert_eq!((ours.height(), ours.base(), ours.best()), (4, 4, id(3)));
		assert_eq!(ours.outputs().root(), fourth.root());
		assert_eq!(ours.in_mind().0, 0);
		// What is to be kept says only that they are the state now.
		let changes = ours.changes();
		assert_eq!(changes.len(), 1);
		let change = &changes[0];
		assert!(change.anew && change.staged && change.undo.is_none());
		assert!(change.records.is_empty() && change.named.is_empty());
		assert_eq!((change.to, change.height, change.next), (id(3), 4, 5));
		keep_all(&mut kept, changes.clone()).unwrap();
		assert_eq!((kept.state().tip(), kept.state().begun()), ((4, id(3)), 4));
		assert!(kept.coming().0.is_none() && !dir.join(kept::COMING_FILE).exists());
		let snapshot = kept.snapshot();
		assert_eq!(snapshot.record(0), fourth.record(0));
		assert_eq!((snapshot.record(1), snapshot.record(5)), (None, None));
		assert_eq!(snapshot.roots().0, fourth.root());
		set_over(&mut ours, &(Stored::of(&store), snapshot), change.seq);
		assert_eq!(ours.in_mind().0, 0);
		assert_eq!(ours.outputs().records(), fourth.records());
		// It goes on from there, and is read as it was left: begun from
		// that block.
		let packed = theirs.block(&id(4)).unwrap();
		assert_eq!(ours.take_packed(&id(4), &packed), Ok(true));
		let mut seq = 0;
		let all = [&blocks[3], &blocks[4]];
		let stored = written(&mut store, &mut kept, &mut ours, &all, &mut seq);
		assert_eq!(stored.1.record(6), after[4].record(6));
		drop(stored);
		let read = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!(read.state, Some(5));
		let read = read.chain;
		assert_eq!((read.height(), read.base(), read.begun()), (5, 4, 4));
		assert_eq!(read.outputs().root(), theirs.outputs().root());
		assert_eq!(read.outputs().records(), theirs.outputs().records());
		assert_eq!(read.in_mind().0, 0);
		drop(read);
		// A state that came whole and was not begun from is let go when
		// the node is opened again: one that was coming is gone on with,
		// and the state is as it was left.
		kept.keep(came(fourth, 3)).unwrap();
		assert_eq!(whole(&kept).0, id(3));
		drop(kept);
		let mut kept = reopened(&dir, UNDO);
		assert!(kept.coming().0.is_none() && !dir.join(kept::COMING_FILE).exists());
		let want = came(third, 2).remove(0);
		kept.keep(vec![want]).unwrap();
		drop(kept);
		let mut kept = reopened(&dir, UNDO);
		assert!(dir.join(kept::COMING_FILE).exists());
		kept.keep(came(third, 2)).unwrap();
		assert_eq!(whole(&kept).0, id(2));
		let read = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!((read.chain.height(), read.chain.begun()), (5, 4));
		assert_eq!(read.chain.outputs().root(), theirs.outputs().root());
		drop(read);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_policies() {
		// An output under a policy through a chain that has no
		// proofs: made in one block, spent in the next by showing a
		// leaf of the policy, kept as bytes and read back, and there
		// again when the block that spent it is taken back.
		let given = 1500 * COIN;
		let policy = Policy(vec![vec![Condition::Signed {
			by: 1,
			keys: vec![key().public().hash()],
		}]]);
		let under = Output {
			key: policy.root(),
			amount: given,
			memo: [1; 20],
		};
		let made = Transaction {
			outputs: vec![under],
			..Transaction::default()
		};
		let mut chain = Chain::new(network());
		let first = mined(&chain, vec![made]);
		assert_eq!(taken(&mut chain, &first), Ok(true));
		let mut spent = Transaction {
			outputs: vec![paid(given, 2)],
			policies: vec![Spend::of(&policy, 0, given, 0).unwrap()],
			covered: 1,
			..Transaction::default()
		};
		let signer = Some((key().public(), key().sign(0, &spent.id())));
		spent.policies[0].shown = vec![Shown::Signers(vec![signer])];
		let block = mined(&chain, vec![spent.clone(), reward(given, 3)]);
		assert_eq!(taken(&mut chain, &block), Ok(true));
		assert_eq!(chain.outputs().record(0), None);
		assert_eq!(chain.outputs().next(), 3);
		// The body as it is kept: the position that the input under
		// the policy spent, and no more of it. The proof stands for
		// what it showed.
		let id = block.header.id();
		assert_eq!(chain.body(&id).unwrap().spent, [0]);
		// What takes the block back has the output that it spent.
		let changes = chain.changes();
		let undo = changes[1].undo.as_ref().unwrap();
		assert_eq!(undo.0.len(), 1);
		assert_eq!(undo.0[0].0, 0);
		// One whose signer did not sign is no block.
		let mut forged = spent.clone();
		let other = Some((key().public(), key().sign(1, &[9; 32])));
		forged.policies[0].shown = vec![Shown::Signers(vec![other])];
		let mut wrong = Chain::new(network());
		assert_eq!(taken(&mut wrong, &first), Ok(true));
		assert!(
			wrong
				.build(vec![forged, reward(given, 3)], due(2), [0; 32])
				.is_err()
		);
		// A branch of more work, which parts after the first block:
		// the chain goes over to it, and the output is there again.
		let mut other = Chain::new(network());
		assert_eq!(taken(&mut other, &first), Ok(true));
		for tag in 20..22 {
			let block = mined(&other, vec![reward(given, tag)]);
			assert_eq!(taken(&mut other, &block), Ok(true));
			let _ = taken(&mut chain, &block);
		}
		assert_eq!(chain.best(), other.best());
		assert_eq!(chain.outputs().root(), other.outputs().root());
		let again = chain.outputs().record(0).unwrap();
		assert_eq!(again.commitment, commitment(&policy.root(), given));
	}

	#[test]
	fn chain_named() {
		// A name through a chain: committed to in one block, revealed
		// in the next, and handed on in a third. The names are of the
		// state that a header names; they are kept in a store, and
		// read from it; and they are taken back with a block.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_named");
		let owner = key().public();
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: owner.hash(),
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		};
		let later = Record {
			owner: [9; 32],
			..alice
		}
		.with_serial(1);
		let (salt, memo) = ([8; 32], [6; 20]);
		let with = |operations: Vec<Op>, tag: u8| Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(given, tag)],
			operations,
			..Transaction::default()
		};
		let operations = [
			vec![Op::Commit {
				commit: alice.commit(&salt),
				memo,
			}],
			// (As many blocks between them as a name may be revealed
			// after its commitment.)
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			Vec::new(),
			vec![Op::Reveal {
				record: alice,
				salt,
				position: 1,
			}],
			vec![Op::Update {
				record: later,
				was: alice.hash(),
				key: owner,
				signature: key().sign(0, &later.to_sign(&alice.hash())),
			}],
		];
		let mut chain = Chain::new(network());
		let mut blocks = Vec::new();
		let none = Names::new().root();
		for (at, operations) in operations.into_iter().enumerate() {
			let block = mined(&chain, vec![with(operations, at as u8 + 1)]);
			assert_eq!(taken(&mut chain, &block), Ok(true));
			// The header names the state: the outputs, and the names.
			let state = state_of(&chain.outputs().root(), &chain.names().root());
			assert_eq!(block.header.state, state);
			let reach = super::reached(&block.header, chain.outputs(), &chain.names().root());
			assert_eq!(block.header.statement, reach.hash());
			assert_eq!(chain.names().root() == none, at < 6);
			blocks.push(block);
		}
		assert_eq!(chain.names().record(&alice.name), Some(later));
		assert_eq!(
			(chain.outputs().record(1), chain.outputs().next()),
			(None, 9)
		);
		// What became of the state, a block at a time: the names that
		// are other than they were, and what the names had before, to
		// take the block back.
		let changes = chain.changes();
		let place = alice.name.place();
		assert_eq!(changes.len(), 8);
		assert!(changes[..6].iter().all(|change| change.named.is_empty()));
		assert_eq!(changes[6].named, [(place, Some(alice))]);
		assert_eq!(changes[7].named, [(place, Some(later))]);
		let had = |change: &super::Change| change.undo.as_ref().map(|undo| undo.2.clone());
		assert_eq!(had(&changes[0]), Some(Vec::new()));
		assert_eq!(had(&changes[6]), Some(vec![(place, None)]));
		assert_eq!(had(&changes[7]), Some(vec![(place, Some(alice))]));
		// The reveal's commitment is among what the block spent.
		assert_eq!(changes[6].undo.as_ref().unwrap().0.len(), 1);

		// Kept, the chain is over the state, with no name in mind: and
		// one that is read from the store and the state has them.
		let commitments = |under: &dyn Under| {
			let mut all = Vec::new();
			under.commitments(&mut |position, made| {
				all.push((position, made));
				true
			});
			all
		};
		let mut txn = store.begin();
		for block in &blocks {
			save_header(&mut txn, &block.header).unwrap();
			save_body(&mut txn, &block.header.id(), &Body::of(&block.body)).unwrap();
		}
		txn.commit().unwrap();
		// Which outputs are commitments to names is kept with them:
		// the one that the first block made, until it was revealed.
		keep_all(&mut kept, changes[..6].to_vec()).unwrap();
		assert_eq!(commitments(&*kept.snapshot()), [(1, 1)]);
		keep_all(&mut kept, changes[6..].to_vec()).unwrap();
		assert_eq!(commitments(&*kept.snapshot()), []);
		let stored = (Stored::of(&store), kept.snapshot());
		assert!(chain.in_mind().0 > 129);
		set_over(&mut chain, &stored, 8);
		assert_eq!(chain.in_mind(), (0, 0));
		assert_eq!(chain.names().record(&alice.name), Some(later));
		assert_eq!(chain.names().beside(place).len(), 128);
		// They are read from the state in the order of their places.
		assert_eq!(chain.names().range(0, u128::MAX), [(place, later)]);
		assert_eq!(chain.names().range(0, place - 1), []);
		assert_eq!(chain.names().range(place + 1, u128::MAX), []);
		drop(stored);
		// Names that come piece by piece are kept beside those, and
		// are read as names are, once all have come: the state that is
		// kept is as it was.
		let mut coming = Names::new();
		let bob = Record {
			name: Name::new("bob").unwrap(),
			..alice
		};
		coming.put(alice);
		coming.put(bob);
		let all = coming.range(0, u128::MAX);
		let whole = ((128, 0), coming.root());
		let output = |amount: u64| crate::outputs::Record {
			commitment: [1; 32],
			memo: [0; 20],
			amount,
			made: 3,
		};
		let records = vec![(7, output(0)), (8, output(5))];
		let mut outputs = Outputs::new();
		outputs.undo(&records, 9);
		let target = pagereceive::Target {
			height: 3,
			id: [5; 32],
			next: 9,
			outputs: outputs.root(),
			names: coming.root(),
		};
		let roots = vec![outputs.node(PIECE, 0).unwrap()];
		let want = Keep::Want(target, roots, vec![whole]);
		kept.keep(vec![want, Keep::Piece(0, records)]).unwrap();
		assert!(kept.coming().0.is_none());
		kept.keep(vec![Keep::Names(0, all.clone())]).unwrap();
		let (Some((id, under, naming)), 3) = kept.coming() else {
			panic!("a state that came whole");
		};
		assert_eq!(id, [5; 32]);
		let over = Names::over(naming);
		assert_eq!((over.root(), over.in_mind()), (coming.root(), 0));
		assert_eq!(over.range(0, u128::MAX), all);
		for (place, record) in &all {
			assert_eq!(over.record(&record.name), Some(*record));
			assert_eq!(over.beside(*place), coming.beside(*place));
		}
		assert_eq!(Names::over(kept.snapshot()).root(), chain.names().root());
		// And of the outputs that came, which are commitments.
		assert_eq!(commitments(&*under), [(7, 3)]);
		assert_eq!(commitments(&*kept.snapshot()), []);
		drop((over, under));
		kept.keep(vec![Keep::Unstage]).unwrap();
		assert!(kept.coming().0.is_none() && kept.coming().1 == 4);
		let read = load(&store, kept.state(), network(), None).unwrap();
		assert_eq!((read.state, read.bad.len()), (Some(8), 0));
		let mut read = read.chain;
		assert_eq!(read.names().root(), chain.names().root());
		assert_eq!(read.names().record(&alice.name), Some(later));
		assert_eq!(read.in_mind().0, 0);
		// The body, as it was kept: with the record that it put.
		let body = read.body(&blocks[7].header.id()).unwrap();
		assert_eq!(body, Body::of(&blocks[7].body));
		assert_eq!(body.named.len(), 1);

		// A branch of more work, which parts after the first block and
		// has nothing of the name: the chain goes over to it, and the
		// name is not registered. Its commitment is there again.
		let mut other = Chain::new(network());
		assert_eq!(taken(&mut other, &blocks[0]), Ok(true));
		let mut branch = Vec::new();
		for tag in 20..28 {
			let block = mined(&other, vec![reward(given, tag)]);
			assert_eq!(taken(&mut other, &block), Ok(true));
			branch.push(block);
		}
		for (at, block) in branch.iter().enumerate() {
			assert_eq!(taken(&mut read, block), Ok(at == 7));
		}
		assert_eq!(read.best(), other.best());
		assert_eq!(
			(read.names().root(), read.names().record(&alice.name)),
			(none, None)
		);
		assert_eq!(read.outputs().root(), other.outputs().root());
		assert!(read.outputs().record(1).is_some());
		// Kept so: seven blocks taken back and eight applied, each a
		// change, the names with them.
		let changes = read.changes();
		assert_eq!(changes.len(), 15);
		assert_eq!(changes[0].named, [(place, Some(alice))]);
		assert_eq!(changes[1].named, [(place, None)]);
		assert!(changes[2..].iter().all(|change| change.named.is_empty()));
		let mut txn = store.begin();
		for block in &branch {
			save_header(&mut txn, &block.header).unwrap();
			save_body(&mut txn, &block.header.id(), &Body::of(&block.body)).unwrap();
		}
		txn.commit().unwrap();
		keep_all(&mut kept, changes).unwrap();
		assert_eq!(commitments(&*kept.snapshot()), [(1, 1)]);
		drop(read);
		let mut again = load(&store, kept.state(), network(), None).unwrap().chain;
		assert_eq!((again.best(), again.names().root()), (other.best(), none));
		assert_eq!(again.names().record(&alice.name), None);
		// And the name is revealed on this branch, its commitment
		// being that branch's too, and in its time.
		let reveal = Op::Reveal {
			record: alice,
			salt,
			position: 1,
		};
		let block = mined(&again, vec![with(vec![reveal], 30)]);
		assert_eq!(taken(&mut again, &block), Ok(true));
		assert_eq!(again.names().record(&alice.name), Some(alice));
		// A block whose header names another state than its
		// operations leave is not one: and leaves the names as they
		// were.
		let update = Op::Update {
			record: later,
			was: alice.hash(),
			key: owner,
			signature: key().sign(0, &later.to_sign(&alice.hash())),
		};
		let mut wrong = mined(&again, vec![with(vec![update], 31)]);
		wrong.header.state = state_of(&again.outputs().root(), &none);
		assert!(again.mine(&mut wrong.header, 0, 10_000));
		assert_eq!(taken(&mut again, &wrong), Err(Invalid::State));
		assert_eq!(again.names().record(&alice.name), Some(alice));
		let _ = fs::remove_dir_all(&dir);
	}

	/// The store and the state, as they were written.
	type Over = (Arc<Stored>, Arc<Snapshot<FileBackend>>);

	/// Puts in `store` the headers of `blocks` and what `chain` has of
	/// their blocks, and in `kept` what became of its state since this
	/// was last done: and gives the store and the state as they then
	/// are, with the number of the last change that they have, which
	/// `seq` is left as.
	fn written(
		store: &mut Store,
		kept: &mut Kept<FileBackend>,
		chain: &mut Chain,
		blocks: &[&Block],
		seq: &mut u64,
	) -> Over {
		let mut txn = store.begin();
		for block in blocks {
			let id = block.header.id();
			save_header(&mut txn, &block.header).unwrap();
			if let Some(bytes) = chain.block(&id) {
				super::save_encoded(&mut txn, &id, &bytes).unwrap();
			}
		}
		let changes = chain.changes();
		for change in &changes {
			super::save_settled(&mut txn, (&change.settled, change.unsettled)).unwrap();
		}
		txn.commit().unwrap();
		*seq = changes.last().map_or(*seq, |change| change.seq);
		keep_all(kept, changes).unwrap();
		(Stored::of(store), kept.snapshot())
	}

	/// Sets `chain` over what `over` has: all that became of its state
	/// up to the change `seq`.
	fn set_over(chain: &mut Chain, (stored, state): &Over, seq: u64) {
		chain.rebase((state.clone(), state.clone()), stored.clone(), seq);
	}

	#[test]
	fn chain_goes_on() {
		// Blocks that waited for one before them are not all applied at
		// once, where the chain has much of the state in mind that is
		// not yet kept: it stops after the first, at a block of more
		// work than it was at, and goes on when it is told to, a block
		// at the least each time. What it comes to is what a chain that
		// applied them all at once comes to.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_goes_on");
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			let before = *chain.header(&block.header.before).unwrap();
			let proof = stamped
				.make(chain.outputs(), chain.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(chain.take_block(&id, block.body.clone(), proof), Ok(true));
			block
		};
		let (mut ours, mut whole) = (proven(), proven());
		let first = grow(&mut whole, 1);
		let id = ours.take_header(&first.header, due(12)).unwrap();
		assert_eq!(ours.take_packed(&id, &whole.block(&id).unwrap()), Ok(true));
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (0, 0));
		// Four blocks after it, whose headers are known: and the last
		// three come before the first of them, and wait for it.
		let blocks: Vec<Block> = (2..=5).map(|memo| grow(&mut whole, memo)).collect();
		let ids: Vec<Digest> = (blocks.iter())
			.map(|block| ours.take_header(&block.header, due(12)).unwrap())
			.collect();
		let give =
			|chain: &mut Chain, id: &Digest| chain.take_packed(id, &whole.block(id).unwrap());
		for at in [3, 2, 1] {
			assert_eq!(give(&mut ours, &ids[at]), Ok(false));
		}
		(ours.mind_most, ours.mind_stop) = (1, usize::MAX);
		assert!(!ours.waits_to_be_kept());
		assert_eq!(give(&mut ours, &ids[0]), Ok(true));
		assert!(ours.waits_to_be_kept());
		assert_eq!((ours.height(), ours.best()), (2, ids[0]));
		// A block of a lighter way that comes meanwhile, and is not
		// applied either: the heavier way is the one gone on along.
		let mut side = proven();
		for block in [&first, &blocks[0]] {
			let id = side.take_header(&block.header, due(12)).unwrap();
			assert_eq!(give(&mut side, &id), Ok(true));
		}
		let lighter = grow(&mut side, 9);
		let lighter = ours.take_header(&lighter.header, due(12)).unwrap();
		ours.mind_stop = 1;
		assert_eq!(
			ours.take_packed(&lighter, &side.block(&lighter).unwrap()),
			Ok(false)
		);
		ours.mind_stop = usize::MAX;
		// On, a block each time, with nothing kept meanwhile: and no
		// further than the last.
		for (height, id) in [(3, ids[1]), (4, ids[2]), (5, ids[3])] {
			assert!(ours.go_on());
			assert_eq!((ours.height(), ours.best()), (height, id));
		}
		assert!(!ours.go_on());
		// Nor along a way whose header is known no longer.
		ours.resumes = Some([7; 32]);
		assert!(!ours.go_on());
		assert_eq!((ours.best(), ours.height()), (whole.best(), whole.height()));
		let (had, have) = (ours.outputs(), whole.outputs());
		assert_eq!((had.root(), had.next()), (have.root(), have.next()));
		// Each block that it applied is a change of the state, in turn.
		let changes = ours.changes();
		let heights: Vec<u32> = changes.iter().map(|change| change.height).collect();
		assert_eq!(heights, [2, 3, 4, 5]);
		// And with room for them, they are applied together.
		let mut room = proven();
		let id = room.take_header(&first.header, due(12)).unwrap();
		assert_eq!(give(&mut room, &id), Ok(true));
		let over_room = {
			let (mut store, mut kept, _) = crate::chain::test::store("chain_goes_on_room");
			let mut seq = 0;
			let stored = written(&mut store, &mut kept, &mut room, &[&first], &mut seq);
			set_over(&mut room, &stored, seq);
			stored
		};
		for block in &blocks {
			room.take_header(&block.header, due(12)).unwrap();
		}
		for at in [3, 2, 1] {
			assert_eq!(give(&mut room, &ids[at]), Ok(false));
		}
		assert_eq!(give(&mut room, &ids[0]), Ok(true));
		assert_eq!((room.height(), room.go_on()), (5, false));
		// And one that has much more in mind than it may applies not
		// even the first, though it came by itself, until that is kept.
		let mut slow = proven();
		let id = slow.take_header(&first.header, due(12)).unwrap();
		assert_eq!(give(&mut slow, &id), Ok(true));
		let (mut store, mut kept, _) = crate::chain::test::store("chain_goes_on_slow");
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut slow, &[&first], &mut seq);
		set_over(&mut slow, &stored, seq);
		for block in &blocks {
			slow.take_header(&block.header, due(12)).unwrap();
		}
		(slow.mind_most, slow.mind_stop) = (1, 2);
		assert_eq!(give(&mut slow, &ids[0]), Ok(true));
		assert_eq!(give(&mut slow, &ids[1]), Ok(false));
		assert_eq!((slow.height(), slow.go_on()), (2, false));
		let stored = written(&mut store, &mut kept, &mut slow, &[&blocks[0]], &mut seq);
		set_over(&mut slow, &stored, seq);
		assert!(slow.go_on());
		assert_eq!((slow.height(), slow.best()), (3, ids[1]));
		drop((over_room, stored));
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(scratch("chain_goes_on_room"));
		let _ = fs::remove_dir_all(scratch("chain_goes_on_slow"));
	}

	#[test]
	fn chain_goes_on_after_refused_block() {
		// A block whose work is done, and whose proof holds for what its
		// header states, but whose body does not come to the state that
		// the header says, is refused: and nothing of what it touched is
		// left in mind for it. Whoever makes blocks does not wait on it,
		// and the block that does hold is applied after it, as it would
		// be had the other never come. The limits are those of a node,
		// and the body is one that a node reads.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_goes_on_after_refused_block");
		let mut ours = Chain::new(network()).proven_by(Arc::new(Stated::default()));
		let first = mined(&ours, vec![reward(given, 1)]);
		let id = ours.take_header(&first.header, due(12)).unwrap();
		let proof = first.header.statement.to_vec();
		assert_eq!(ours.take_block(&id, first.body.clone(), proof), Ok(true));
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (0, 0));
		// The block after it, which holds: and two others of the same
		// header but for what it says its block spends and makes, with
		// the work done again. Each states what that block does, so that
		// the proof of that block is a proof of it: but its body is that
		// block's with as many records of names as a body has room for.
		let honest = mined(&ours, vec![reward(given, 2)]);
		let stated = honest.header.statement.to_vec();
		let other = |chain: &Chain, tag: u8| {
			let mut body = Body::of(&honest.body);
			let room = (body::MOST - body.len()) / body::NAMED;
			let record = |at: usize| Record {
				name: Name::new(&format!("n{tag}_{at}")).unwrap(),
				owner: [tag; 32],
				value: [3; 32],
				memo: [0; 32],
			};
			body.named = (0..room).map(|at| (1, record(at))).collect();
			assert_eq!(Body::decode(&body.encode()).as_ref(), Some(&body));
			let (spends, makes) = body.hashes();
			let mut header = honest.header;
			header.body = body_of(&spends, &makes);
			assert!(chain.mine(&mut header, 0, 10_000));
			(header, body)
		};
		assert!(!ours.waits_to_be_kept());
		for tag in [1, 2] {
			let (header, body) = other(&ours, tag);
			let id = ours.take_header(&header, due(12)).unwrap();
			let taken = ours.take_block(&id, body, stated.clone());
			assert!(taken.is_err(), "{taken:?}");
			assert_eq!((ours.height(), ours.best()), (1, first.header.id()));
			// Nothing was applied since the state was kept: there is
			// nothing for whoever makes blocks to wait for.
			assert!(
				!ours.waits_to_be_kept(),
				"whoever makes blocks waits for a refused block to be kept: {:?} in mind",
				ours.in_mind()
			);
		}
		// The block that holds comes after them, and is applied.
		let id = ours.take_header(&honest.header, due(12)).unwrap();
		assert_eq!(
			ours.take_block(&id, honest.body.clone(), stated),
			Ok(true),
			"the block that holds is not applied: {:?} in mind",
			ours.in_mind()
		);
		assert_eq!((ours.height(), ours.best()), (2, id));
		drop(stored);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_read_with_refused_block_waits_for_nothing() {
		// A block whose proof held, and that was had and not yet applied
		// when the node stopped, is in the store when the node starts
		// again: as one is that waited for the state to be kept. It is
		// applied as the chain is read, with no proof checked, and if
		// its body does not come to the state that its header says it
		// is refused there, and told of as bad. Nothing of what it
		// touched is left in mind for it: the chain that was read is
		// over the store as it is, and whoever makes blocks waits for
		// nothing, as nothing was applied. Starting again is what a node
		// that such blocks have stopped is to be set right by. The
		// limits are those of a node, and the body is one that a node
		// reads.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_read_with_refused_block_waits_for_nothing");
		let stated: Arc<Stated> = Arc::new(Stated::default());
		let mut ours = Chain::new(network()).proven_by(stated.clone());
		let first = mined(&ours, vec![reward(given, 1)]);
		let id = ours.take_header(&first.header, due(12)).unwrap();
		let proof = first.header.statement.to_vec();
		assert_eq!(ours.take_block(&id, first.body.clone(), proof), Ok(true));
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		// The block after it, which holds: and another of the same header
		// but for what it says its block spends and makes, whose body is
		// that block's with as many records of names as a body has room
		// for. The proof of the one is a proof of the other.
		let honest = mined(&ours, vec![reward(given, 2)]);
		let stating = honest.header.statement.to_vec();
		let mut body = Body::of(&honest.body);
		let room = (body::MOST - body.len()) / body::NAMED;
		let record = |at: usize| Record {
			name: Name::new(&format!("n_{at}")).unwrap(),
			owner: [1; 32],
			value: [3; 32],
			memo: [0; 32],
		};
		body.named = (0..room).map(|at| (1, record(at))).collect();
		assert_eq!(Body::decode(&body.encode()).as_ref(), Some(&body));
		let (spends, makes) = body.hashes();
		let mut header = honest.header;
		header.body = body_of(&spends, &makes);
		assert!(ours.mine(&mut header, 0, 10_000));
		let refused = header.id();
		// The store has it, as it has a block that was proven and waits.
		let mut txn = store.begin();
		save_header(&mut txn, &header).unwrap();
		super::save_encoded(&mut txn, &refused, &body::pack(&body, &stating)).unwrap();
		txn.commit().unwrap();
		drop((ours, stored));
		let loaded = load(&store, kept.state(), network(), Some(stated)).unwrap();
		assert_eq!(
			(loaded.state, loaded.chain.height(), loaded.bad),
			(Some(1), 1, vec![refused])
		);
		// The chain is set over the store as it is, as a node's is when it
		// starts: with no change of the state kept since it was read, as
		// there was none.
		let mut read = loaded.chain;
		let over: Over = (Stored::of(&store), kept.snapshot());
		set_over(&mut read, &over, 0);
		assert!(
			!read.waits_to_be_kept(),
			"whoever makes blocks waits, after the node started again, for a refused block to \
			 be kept: {:?} in mind",
			read.in_mind()
		);
		// And the block that holds is applied when it comes.
		let id = read.take_header(&honest.header, due(12)).unwrap();
		assert_eq!(read.take_block(&id, honest.body.clone(), stating), Ok(true));
		assert_eq!((read.height(), read.best()), (2, id));
		drop((read, over));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_refused_block_keeps_nothing_of_block_before_in_mind() {
		// A block that is refused for its state, and that touched what
		// the block before it put, which was in mind and not yet kept:
		// here it spends the output that the block before made, and does
		// nothing else. The state is as it was, there and then, with as
		// much in mind as there was. And what the block before put is in
		// mind no longer than it would have been: once that block is
		// kept, and the chain set over it, nothing is in mind, and
		// whoever makes blocks waits for nothing, however little he
		// would wait for.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) =
			store("chain_refused_block_keeps_nothing_of_block_before_in_mind");
		let mut ours = Chain::new(network()).proven_by(Arc::new(Stated::default()));
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			let proof = block.header.statement.to_vec();
			assert_eq!(chain.take_block(&id, block.body.clone(), proof), Ok(true));
			block
		};
		let first = grow(&mut ours, 1);
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (0, 0));
		// The second block is applied, and not yet kept: what it put is
		// in mind.
		let second = grow(&mut ours, 2);
		let position = ours.outputs().next() - 1;
		let state = |chain: &Chain| {
			let outputs = chain.outputs();
			(
				outputs.root(),
				outputs.next(),
				outputs.record(position),
				chain.names().root(),
			)
		};
		let (was, minded) = (state(&ours), ours.in_mind());
		assert!(was.2.is_some() && minded.0 > 0);
		// A third, whose header is that of the block that holds, but for
		// what it says its block spends and makes: which is the output
		// that the second made, spent, and nothing made.
		let honest = mined(&ours, vec![reward(given, 3)]);
		let stating = honest.header.statement.to_vec();
		let body = Body {
			spent: vec![position],
			..Body::default()
		};
		let (spends, makes) = body.hashes();
		let mut header = honest.header;
		header.body = body_of(&spends, &makes);
		assert!(ours.mine(&mut header, 0, 10_000));
		let id = ours.take_header(&header, due(12)).unwrap();
		let taken = ours.take_block(&id, body, stating.clone());
		assert!(taken.is_err(), "{taken:?}");
		assert_eq!((ours.height(), ours.best()), (2, second.header.id()));
		// The state is as it was, though the store has not the second
		// block's yet: and no more or less of it is in mind.
		assert_eq!((state(&ours), ours.in_mind()), (was, minded));
		// The second block is kept, and the chain set over it: nothing
		// was applied since.
		let stored = written(&mut store, &mut kept, &mut ours, &[&second], &mut seq);
		set_over(&mut ours, &stored, seq);
		assert_eq!(state(&ours), was);
		ours.mind_most = 0;
		assert!(
			!ours.waits_to_be_kept(),
			"what a kept block put is still in mind, for a refused block that touched it: {:?}",
			ours.in_mind()
		);
		// And the block that holds is applied after it.
		let id = ours.take_header(&honest.header, due(12)).unwrap();
		assert_eq!(ours.take_block(&id, honest.body.clone(), stating), Ok(true));
		assert_eq!((ours.height(), ours.best()), (3, id));
		drop(stored);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_goes_on_to_blocks_before_refused_block() {
		// Blocks that waited together, the last of which does not come
		// to the state that its header says: the chain stopped after the
		// first of them, for having much in mind that was not kept, and
		// goes on when that is kept. The last is refused then, and
		// forgotten: and the blocks before it, which hold and are had,
		// are what the chain is at, as they would be had the last never
		// come. They are not taken back for it and left so.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_goes_on_to_blocks_before_refused_block");
		let proven = || Chain::new(network()).proven_by(Arc::new(Stated::default()));
		let give = |chain: &mut Chain, id: &Digest, block: &Block| {
			let proof = block.header.statement.to_vec();
			chain.take_block(id, block.body.clone(), proof)
		};
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			assert_eq!(give(chain, &id, &block), Ok(true));
			block
		};
		let (mut ours, mut whole) = (proven(), proven());
		let first = grow(&mut whole, 1);
		let id = ours.take_header(&first.header, due(12)).unwrap();
		assert_eq!(give(&mut ours, &id, &first), Ok(true));
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		// Three blocks after it, which hold: and a fourth, whose header is
		// that of a block that holds but for what it says its block spends
		// and makes, and whose body puts a record of a name besides.
		let blocks: Vec<Block> = (2..=4).map(|memo| grow(&mut whole, memo)).collect();
		let honest = mined(&whole, vec![reward(given, 5)]);
		let mut body = Body::of(&honest.body);
		let record = Record {
			name: Name::new("refused").unwrap(),
			owner: [1; 32],
			value: [3; 32],
			memo: [0; 32],
		};
		body.named = vec![(1, record)];
		let (spends, makes) = body.hashes();
		let mut header = honest.header;
		header.body = body_of(&spends, &makes);
		assert!(whole.mine(&mut header, 0, 10_000));
		let ids: Vec<Digest> = (blocks.iter())
			.map(|block| ours.take_header(&block.header, due(12)).unwrap())
			.collect();
		let refused = ours.take_header(&header, due(12)).unwrap();
		// All but the first of them come, and wait for it.
		for at in [2, 1] {
			assert_eq!(give(&mut ours, &ids[at], &blocks[at]), Ok(false));
		}
		let stating = honest.header.statement.to_vec();
		assert_eq!(ours.take_block(&refused, body, stating), Ok(false));
		// The first comes, with much in mind: the chain stops after it.
		(ours.mind_most, ours.mind_stop) = (1, usize::MAX);
		assert_eq!(give(&mut ours, &ids[0], &blocks[0]), Ok(true));
		assert_eq!((ours.height(), ours.best()), (2, ids[0]));
		// That is kept, and the chain goes on: as a node does, with the
		// limits of one.
		let stored = written(&mut store, &mut kept, &mut ours, &[&blocks[0]], &mut seq);
		set_over(&mut ours, &stored, seq);
		(ours.mind_most, ours.mind_stop) = (super::MIND_MOST, super::MIND_STOP);
		for _ in 0..4 {
			ours.go_on();
		}
		assert!(!ours.has(&refused));
		assert_eq!(
			(ours.height(), ours.best()),
			(4, ids[2]),
			"the blocks that hold, and are had, are not gone on to after the refused one"
		);
		let (had, have) = (ours.outputs(), whole.outputs());
		assert_eq!((had.root(), had.next()), (have.root(), have.next()));
		drop(stored);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_goes_on_to_block_beside_refused_block() {
		// A chain that has more in mind than it may applies no block
		// until that is kept, though one came by itself. The block that
		// holds comes then, and waits: and after it another of the same
		// height and the same work, which does not come to the state
		// that its header says, and waits as the first does. When what
		// was in mind is kept the chain goes on: the second is refused,
		// and forgotten, and the first, which holds and is had, is what
		// the chain is at. It is not left unapplied for the one that
		// came after it.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_goes_on_to_block_beside_refused_block");
		let mut ours = Chain::new(network()).proven_by(Arc::new(Stated::default()));
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			let proof = block.header.statement.to_vec();
			assert_eq!(chain.take_block(&id, block.body.clone(), proof), Ok(true));
			block
		};
		let first = grow(&mut ours, 1);
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		// The second block is applied, and not yet kept: what it put is
		// in mind, and that is more than the chain may have there.
		let second = grow(&mut ours, 2);
		(ours.mind_most, ours.mind_stop) = (1, 1);
		assert!(ours.in_mind().0 > 1);
		// The third, which holds: and another, whose header is the same
		// but for what it says its block spends and makes, and whose
		// body puts a record of a name besides.
		let honest = mined(&ours, vec![reward(given, 3)]);
		let stating = honest.header.statement.to_vec();
		let mut body = Body::of(&honest.body);
		let record = Record {
			name: Name::new("refused").unwrap(),
			owner: [1; 32],
			value: [3; 32],
			memo: [0; 32],
		};
		body.named = vec![(1, record)];
		let (spends, makes) = body.hashes();
		let mut header = honest.header;
		header.body = body_of(&spends, &makes);
		assert!(ours.mine(&mut header, 0, 10_000));
		let id = ours.take_header(&honest.header, due(12)).unwrap();
		let taken = ours.take_block(&id, honest.body.clone(), stating.clone());
		assert_eq!((taken, ours.height()), (Ok(false), 2));
		let refused = ours.take_header(&header, due(12)).unwrap();
		assert_eq!(ours.take_block(&refused, body, stating), Ok(false));
		// The second is kept, and the chain goes on: as a node does, with
		// the limits of one.
		let stored = written(&mut store, &mut kept, &mut ours, &[&second], &mut seq);
		set_over(&mut ours, &stored, seq);
		(ours.mind_most, ours.mind_stop) = (super::MIND_MOST, super::MIND_STOP);
		for _ in 0..4 {
			ours.go_on();
		}
		assert!(!ours.has(&refused));
		assert_eq!(
			(ours.height(), ours.best()),
			(3, id),
			"the block that holds, and is had, is not gone on to after the refused one"
		);
		drop(stored);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_goes_on_back() {
		// A way that takes a block back is applied as far as a chain of
		// more work than the one it left, and, with much in mind, no
		// further: it goes on from there as any other way does.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_goes_on_back");
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			let before = *chain.header(&block.header.before).unwrap();
			let proof = stamped
				.make(chain.outputs(), chain.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(chain.take_block(&id, block.body.clone(), proof), Ok(true));
			block
		};
		let give = |chain: &mut Chain, from: &Chain, block: &Block| {
			let id = chain.take_header(&block.header, due(12)).unwrap();
			chain.take_packed(&id, &from.block(&id).unwrap())
		};
		let (mut ours, mut whole, mut side) = (proven(), proven(), proven());
		let first = grow(&mut whole, 1);
		assert_eq!(give(&mut ours, &whole, &first), Ok(true));
		assert_eq!(give(&mut side, &whole, &first), Ok(true));
		let mut seq = 0;
		let stored = written(&mut store, &mut kept, &mut ours, &[&first], &mut seq);
		set_over(&mut ours, &stored, seq);
		// The chain is at a block that the others do not have.
		let left = grow(&mut side, 9);
		assert_eq!(give(&mut ours, &side, &left), Ok(true));
		// Four blocks of a chain of more work, the first of which comes
		// last.
		let blocks: Vec<Block> = (2..=5).map(|memo| grow(&mut whole, memo)).collect();
		let ids: Vec<Digest> = (blocks.iter())
			.map(|block| ours.take_header(&block.header, due(12)).unwrap())
			.collect();
		for at in [3, 2, 1] {
			assert_eq!(give(&mut ours, &whole, &blocks[at]), Ok(false));
		}
		(ours.mind_most, ours.mind_stop) = (1, usize::MAX);
		assert_eq!(give(&mut ours, &whole, &blocks[0]), Ok(true));
		// (The second is of the same work as the block left: the third is
		// the first of more.)
		assert_eq!((ours.height(), ours.best()), (3, ids[1]));
		for (height, id) in [(4, ids[2]), (5, ids[3])] {
			assert!(ours.go_on());
			assert_eq!((ours.height(), ours.best()), (height, id));
		}
		assert!(!ours.go_on());
		let (had, have) = (ours.outputs(), whole.outputs());
		assert_eq!((had.root(), had.next()), (have.root(), have.next()));
		drop(stored);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_over() {
		// A chain over a store has in mind what the store has not yet,
		// and no more: the outputs, the hashes of their tree and the
		// blocks are read from the store when they are wanted.
		let given = 1500 * COIN;
		let (mut store, mut kept, dir) = store("chain_over");
		let stamped = Stamped::new(true);
		let proven = || Chain::new(network()).proven_by(stamped.clone());
		let grow = |chain: &mut Chain, transactions: Vec<Transaction>| {
			let block = mined(chain, transactions);
			let id = chain.take_header(&block.header, due(12)).unwrap();
			let before = *chain.header(&block.header.before).unwrap();
			let proof = stamped
				.make(chain.outputs(), chain.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(
				chain.take_block(&id, block.body.clone(), proof.clone()),
				Ok(true)
			);
			(block, proof)
		};
		// Two chains of the same blocks: one that is to be over the
		// store, and one that is all in mind, to hold it to.
		let (mut ours, mut whole) = (proven(), proven());
		let mut blocks = Vec::new();
		for memo in 1..=3 {
			blocks.push(grow(&mut ours, vec![reward(given, memo)]).0);
		}
		let spend = spending(&[(1, given)], vec![paid(given, 9)], 0);
		blocks.push(grow(&mut ours, vec![spend, reward(given, 4)]).0);
		let give = |chain: &mut Chain, from: &Chain, block: &Block| {
			let id = chain.take_header(&block.header, due(12)).unwrap();
			chain.take_packed(&id, &from.block(&id).unwrap())
		};
		for block in &blocks {
			assert_eq!(give(&mut whole, &ours, block), Ok(true));
		}
		let same = |ours: &Chain, whole: &Chain| {
			assert_eq!((ours.best(), ours.height()), (whole.best(), whole.height()));
			let (had, have) = (ours.outputs(), whole.outputs());
			assert_eq!((had.root(), had.next()), (have.root(), have.next()));
			for position in 0..have.next() + 1 {
				assert_eq!(had.record(position), have.record(position));
				assert_eq!(had.beside(position), have.beside(position));
			}
			for height in 1..=whole.height() {
				let id = whole.at(height).unwrap();
				assert_eq!(ours.block(&id), whole.block(&id), "block {}", height);
				assert_eq!(ours.body(&id), whole.body(&id));
				assert_eq!(ours.proof(&id), whole.proof(&id));
				assert!(ours.has(&id));
			}
		};
		same(&ours, &whole);
		// All of it is in mind, until the store has it.
		let (outputs, held) = ours.in_mind();
		assert!(outputs > 42 && held == 4, "{:?}", ours.in_mind());
		let mut seq = 0;
		let all: Vec<&Block> = blocks.iter().collect();
		let stored = written(&mut store, &mut kept, &mut ours, &all, &mut seq);
		assert_eq!(seq, 4);
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (0, 0));
		same(&ours, &whole);
		// The store has not yet what a block does that is applied
		// after: that is in mind, and the rest is not.
		let (fifth, _) = grow(&mut ours, vec![reward(given, 5)]);
		assert_eq!(give(&mut whole, &ours, &fifth), Ok(true));
		same(&ours, &whole);
		let (outputs, held) = ours.in_mind();
		assert!(
			outputs > 0 && outputs < 2 * 42 && held == 1,
			"{:?}",
			ours.in_mind()
		);
		// A store that has less than the chain has put is one that the
		// chain is set over all the same: what it has not is kept in
		// mind.
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (outputs, 1));
		same(&ours, &whole);

		// Another chain, of more work, that parted after the second
		// block: its last block comes first with a proof that is none.
		// The chain goes back three blocks, on along the other, finds
		// that block not to hold, and puts all back as it was: with
		// the blocks that it took back read from the store.
		let mut rivals = proven();
		for block in &blocks[..2] {
			assert_eq!(give(&mut rivals, &whole, block), Ok(true));
		}
		let rival: Vec<(Block, Vec<u8>)> = (60..64)
			.map(|memo| grow(&mut rivals, vec![reward(given, memo)]))
			.collect();
		for (at, (block, proof)) in rival.iter().enumerate() {
			let id = ours.take_header(&block.header, due(12)).unwrap();
			let proof = if at == 3 {
				b"no proof".to_vec()
			} else {
				proof.clone()
			};
			let took = ours.take_block(&id, block.body.clone(), proof);
			assert_eq!(
				took,
				if at == 3 {
					Err(Invalid::Proof)
				} else {
					Ok(false)
				}
			);
		}
		same(&ours, &whole);
		assert!(!ours.has(&rival[3].0.header.id()));
		// And with the proof that is one, it goes over.
		let last = rival[3].0.header.id();
		assert_eq!(
			ours.take_block(&last, rival[3].0.body.clone(), rival[3].1.clone()),
			Ok(true)
		);
		same(&ours, &rivals);
		// Kept, and the chain set over it: nothing is in mind, and the
		// blocks of both chains are there to be read.
		let mut all: Vec<&Block> = rival.iter().map(|(block, _)| block).collect();
		all.push(&fifth);
		let stored = written(&mut store, &mut kept, &mut ours, &all, &mut seq);
		set_over(&mut ours, &stored, seq);
		assert_eq!(ours.in_mind(), (0, 0));
		same(&ours, &rivals);
		let fifth_id = fifth.header.id();
		assert_eq!(ours.block(&fifth_id), whole.block(&fifth_id));
		// And a chain that is read from that store is the same, with
		// nothing in mind.
		let loaded = load(&store, kept.state(), network(), Some(stamped.clone())).unwrap();
		assert_eq!(
			(loaded.headers, loaded.bodies, loaded.state),
			(9, 9, Some(6))
		);
		same(&loaded.chain, &rivals);
		assert_eq!(loaded.chain.in_mind(), (0, 0));

		// A node that begins anew from a block has all of that state
		// in mind until it is kept: and is not set over what a store
		// had of the state before, which is of another chain.
		let mut late = proven();
		for block in &blocks {
			assert_eq!(give(&mut late, &whole, block), Ok(true));
		}
		for (block, _) in &rival {
			late.take_header(&block.header, due(12)).unwrap();
		}
		late.changes();
		assert_eq!(
			late.take_packed(&last, &rivals.block(&last).unwrap()),
			Ok(false)
		);
		let begun = Outputs::from_bytes(&rivals.snapshot()).unwrap();
		assert_eq!(late.begin_at(&last, begun), Ok(()));
		let root = rivals.outputs().root();
		assert_eq!(late.outputs().root(), root);
		let before = Stored::of(&store);
		late.rebase((stored.1.clone(), stored.1.clone()), before, 0);
		assert_eq!(late.outputs().root(), root);
		assert!(late.in_mind().0 > 42);
		for position in 0..rivals.outputs().next() + 1 {
			assert_eq!(
				late.outputs().record(position),
				rivals.outputs().record(position)
			);
		}
		// Kept, in a store of its own: and then it is over that.
		let (mut other, mut other_kept, other_dir) = self::store("chain_over_late");
		let mut seq = 0;
		let stored = written(&mut other, &mut other_kept, &mut late, &[], &mut seq);
		assert!(seq > 0);
		assert_eq!(other_kept.state().begun(), 6);
		set_over(&mut late, &stored, seq);
		assert_eq!(late.in_mind().0, 0);
		assert_eq!(late.outputs().root(), root);
		for position in 0..rivals.outputs().next() + 1 {
			assert_eq!(
				late.outputs().record(position),
				rivals.outputs().record(position)
			);
		}
		let _ = fs::remove_dir_all(&dir);
		let _ = fs::remove_dir_all(&other_dir);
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
		// (Whose header says of the state after it what is not so:
		// which is not seen until its turn comes.)
		let mut second = theirs
			.build(vec![reward(given, 3)], due(2), [0; 32])
			.unwrap();
		second.header.state = [9; 32];
		assert!(theirs.mine(&mut second.header, 0, 10_000));
		for block in [&first, &second] {
			ours.take_header(&block.header, due(2)).unwrap();
		}
		assert!(ours.forgotten().is_empty());
		// Transactions that are not a block's own are not taken for
		// it at all, though it waits.
		assert_eq!(
			ours.take_body(&second.header.id(), vec![reward(given, 4)]),
			Err(Invalid::Body)
		);
		assert!(ours.forgotten().is_empty());
		// The second waits, and does not hold.
		assert_eq!(
			ours.take_body(&second.header.id(), second.body.clone()),
			Ok(false)
		);
		assert_eq!(
			ours.take_body(&first.header.id(), first.body.clone()),
			Err(Invalid::State)
		);
		assert_eq!(ours.forgotten(), [second.header.id()]);
		assert!(ours.forgotten().is_empty());
		assert_eq!(ours.height(), 1);
	}

	#[test]
	fn chain_work_done_before() {
		// The work of a header may be done before the header is given
		// to the chain: the chain is told what it came to, and does
		// not do it again.
		let mut theirs = Chain::new(network());
		let blocks: Vec<Block> = (1..=4u8)
			.map(|memo| {
				let block = mined(&theirs, vec![reward(1500 * COIN, memo)]);
				assert_eq!(taken(&mut theirs, &block), Ok(true));
				block
			})
			.collect();
		let headers: Vec<Header> = blocks.iter().map(|block| block.header).collect();
		let work = network().work;
		let mut chain = Chain::new(network());
		// Which are worth it: those that are not known, each after
		// one that is known or that is before it among them.
		assert_eq!(chain.unworked(&headers, false, due(9)), headers);
		assert_eq!(chain.unworked(&headers[1..], false, due(9)), []);
		assert_eq!(
			chain.unworked(&[headers[0], headers[2]], false, due(9)),
			[headers[0]]
		);
		chain.take_header(&headers[0], headers[0].time).unwrap();
		assert_eq!(chain.unworked(&headers, false, due(9)), headers[1..]);
		// And not one whose claim does not meet its target: which is
		// seen without the work.
		let mut unmet = headers[1];
		unmet.mix = [0xff; 32];
		let other = chain.unworked(&[unmet], false, due(9));
		assert!(other.is_empty() || other[0].worked(&work).is_none());
		// What the work came to, as it is told, is what is gone by:
		// that it came to nothing, or to another thing than the
		// header claims, though the header's work is done.
		let id = headers[1].id();
		chain.worked(vec![(id, None)]);
		let refused = chain.take_header(&headers[1], headers[1].time);
		assert_eq!(refused, Err(Invalid::Work));
		chain.worked(vec![(id, Some([7; 32]))]);
		let refused = chain.take_header(&headers[1], headers[1].time);
		assert_eq!(refused, Err(Invalid::Work));
		// It is used once: the header is then held to its own work.
		assert_eq!(chain.take_header(&headers[1], headers[1].time), Ok(id));
		// As it truly came to: taken. What is told of a header is
		// kept until that header is given, which may be after others:
		// and what is told of it again is what is gone by.
		let done = |header: &Header| (header.id(), header.worked(&work));
		chain.worked(vec![done(&headers[2]), (headers[3].id(), None)]);
		chain.worked(Vec::new());
		assert_eq!(
			chain.take_header(&headers[2], headers[2].time),
			Ok(headers[2].id())
		);
		chain.worked(vec![done(&headers[3])]);
		assert_eq!(
			chain.take_header(&headers[3], headers[3].time),
			Ok(headers[3].id())
		);
		// Headers that were asked for, and are on their way: those
		// whose header before is not known yet are worth it too.
		let chain = Chain::new(network());
		assert_eq!(chain.unworked(&headers[2..], false, due(9)), []);
		assert_eq!(chain.unworked(&headers[2..], true, due(9)), headers[2..]);
		// But not one that could be no header: whose claim meets no
		// target that a header of its height may have, or that is from
		// later than any may be yet.
		let mut far = headers[3];
		far.height = 1 << 30;
		assert_eq!(chain.unworked(&[far], true, due(9)), []);
		let mut early = headers[3];
		early.time = due(9) + super::AHEAD + 1;
		assert_eq!(chain.unworked(&[early], true, due(9)), []);
	}

	#[test]
	fn chain_ahead() {
		// A block applied ahead, to a copy of the state, with the
		// chain let go: the chain takes what that came to for its
		// own, and is then as one that applied the block itself.
		let given = 1500 * COIN;
		let mut theirs = Chain::new(network());
		let grow = |theirs: &mut Chain, transactions: Vec<Transaction>| {
			let block = mined(theirs, transactions);
			assert_eq!(taken(theirs, &block), Ok(true));
			block
		};
		let mut blocks: Vec<Block> = (1..=3)
			.map(|memo| grow(&mut theirs, vec![reward(given, memo)]))
			.collect();
		let spend = spending(&[(1, given)], vec![paid(given, 9)], 0);
		blocks.push(grow(&mut theirs, vec![spend, reward(given, 4)]));
		// Two blocks after the fourth: the one that comes first, and
		// another, with one after it, which are then more work.
		let other = mined(&theirs, vec![reward(given, 50)]);
		blocks.extend((5..=6).map(|memo| grow(&mut theirs, vec![reward(given, memo)])));
		let proven = || {
			let mut chain = Chain::new(network()).proven_by(Arc::new(Stated::default()));
			chain.defer_proofs();
			chain
		};
		// One chain is given each block applied ahead, and one
		// applies them itself: to hold the first to.
		let (mut ours, mut plain) = (proven(), proven());
		let proof = |block: &Block| block.header.statement.to_vec();
		let give = |chain: &mut Chain, block: &Block| {
			let id = chain.take_header(&block.header, block.header.time).unwrap();
			assert_eq!(
				chain.take_block(&id, block.body.clone(), proof(block)),
				Ok(false)
			);
			id
		};
		let same = |ours: &Chain, plain: &Chain| {
			assert_eq!((ours.best(), ours.height()), (plain.best(), plain.height()));
			let (had, have) = (ours.outputs(), plain.outputs());
			assert_eq!((had.root(), had.next()), (have.root(), have.next()));
			assert_eq!(ours.names().root(), plain.names().root());
			for position in 0..have.next() + 1 {
				assert_eq!(had.record(position), have.record(position));
				assert_eq!(had.beside(position), have.beside(position));
			}
			// What is to be kept of each change, and what takes each
			// block back, and what is in mind.
			assert_eq!(ours.changes, plain.changes);
			assert_eq!(ours.applied, plain.applied);
			assert_eq!((ours.seq, ours.in_mind()), (plain.seq, plain.in_mind()));
		};
		let ahead = |chain: &mut Chain, block: &Block| {
			let ahead = chain.tip().ahead(&block.header, &Body::of(&block.body));
			chain.ahead(ahead.expect("a block that holds"));
		};
		for (at, block) in blocks[..3].iter().enumerate() {
			let id = give(&mut ours, block);
			give(&mut plain, block);
			ahead(&mut ours, block);
			assert_eq!(ours.verified(&id, &proof(block), true), Ok(true));
			assert_eq!(plain.verified(&id, &proof(block), true), Ok(true));
			assert_eq!((ours.adopted, plain.adopted), (at + 1, 0));
			same(&ours, &plain);
		}
		// Nothing comes of a block that is not the one after, nor of
		// one whose transactions are not what its header says.
		let tip = ours.tip();
		assert!(
			tip.ahead(&blocks[4].header, &Body::of(&blocks[4].body))
				.is_none()
		);
		assert!(
			tip.ahead(&blocks[2].header, &Body::of(&blocks[2].body))
				.is_none()
		);
		assert!(
			tip.ahead(&blocks[3].header, &Body::of(&blocks[2].body))
				.is_none()
		);
		// The chain is set over a store after the copy is made, and
		// before what came of the copy is given: that is set over
		// the store too, and has in mind what the block did and no
		// more. (The block spends an output that the store has.)
		let (mut store, mut kept, dir) = store("chain_ahead");
		let mut seq = 0;
		let all: Vec<&Block> = blocks[..3].iter().collect();
		let stored = written(&mut store, &mut kept, &mut ours, &all, &mut seq);
		plain.changes();
		let fourth = &blocks[3];
		let made = ours
			.tip()
			.ahead(&fourth.header, &Body::of(&fourth.body))
			.unwrap();
		for chain in [&mut ours, &mut plain] {
			set_over(chain, &stored, seq);
			assert_eq!(chain.in_mind(), (0, 0));
		}
		let id = give(&mut ours, fourth);
		give(&mut plain, fourth);
		ours.ahead(made);
		assert_eq!(ours.verified(&id, &proof(fourth), true), Ok(true));
		assert_eq!(plain.verified(&id, &proof(fourth), true), Ok(true));
		assert_eq!((ours.adopted, ours.outputs().record(1)), (4, None));
		same(&ours, &plain);
		// What came of a copy is of no use once the state has changed
		// since, though it has come back to the same block: the other
		// fifth block is applied, and then taken back for the two
		// that are more work. The chain applies the fifth itself.
		let stale = ours
			.tip()
			.ahead(&blocks[4].header, &Body::of(&blocks[4].body))
			.unwrap();
		let id = give(&mut ours, &other);
		give(&mut plain, &other);
		ahead(&mut ours, &other);
		assert_eq!(ours.verified(&id, &proof(&other), true), Ok(true));
		assert_eq!(plain.verified(&id, &proof(&other), true), Ok(true));
		assert_eq!(ours.adopted, 5);
		same(&ours, &plain);
		for (block, moved) in [(&blocks[4], false), (&blocks[5], true)] {
			let id = give(&mut ours, block);
			give(&mut plain, block);
			assert_eq!(plain.verified(&id, &proof(block), true), Ok(moved));
			if moved {
				ours.ahead(stale);
				assert_eq!(ours.verified(&id, &proof(block), true), Ok(true));
				break;
			}
			assert_eq!(ours.verified(&id, &proof(block), true), Ok(false));
		}
		assert_eq!((ours.adopted, ours.height()), (5, 6));
		assert!(ours.ahead.is_none());
		same(&ours, &plain);
		// And a chain that checks the proofs of its blocks itself
		// takes nothing for its own: it has not been told that the
		// signatures hold.
		let mut checks = Chain::new(network()).proven_by(Arc::new(Stated::default()));
		let first = &blocks[0];
		let made = checks
			.tip()
			.ahead(&first.header, &Body::of(&first.body))
			.unwrap();
		checks.ahead(made);
		let id = checks
			.take_header(&first.header, first.header.time)
			.unwrap();
		assert_eq!(
			checks.take_block(&id, first.body.clone(), proof(first)),
			Ok(true)
		);
		assert_eq!((checks.adopted, checks.height()), (0, 1));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_proofs_apart() {
		// Proofs that are checked by whoever gives the blocks: a
		// block that is given waits, and the chain goes on by it when
		// it is told that the proof holds.
		let mut theirs = Chain::new(network());
		let blocks: Vec<Block> = (1..=5u8)
			.map(|memo| {
				let block = mined(&theirs, vec![reward(1500 * COIN, memo)]);
				assert_eq!(taken(&mut theirs, &block), Ok(true));
				block
			})
			.collect();
		let stated = Arc::new(Stated::default());
		let mut chain = Chain::new(network()).proven_by(stated.clone());
		// Until it is asked for, the chain checks them as ever.
		let proof = |block: &Block| block.header.statement.to_vec();
		let give = |chain: &mut Chain, block: &Block, proof: Vec<u8>| {
			let id = chain.take_header(&block.header, block.header.time).unwrap();
			chain.take_block(&id, block.body.clone(), proof)
		};
		assert_eq!(give(&mut chain, &blocks[0], proof(&blocks[0])), Ok(true));
		assert_eq!(
			(chain.height(), stated.checks.load(Ordering::Relaxed)),
			(1, 1)
		);
		chain.defer_proofs();
		let ids: Vec<Digest> = blocks.iter().map(|block| block.header.id()).collect();
		// Given: had, and waiting. The chain is where it was, and the
		// block is not to be had of it by others, until its proof is
		// found to hold.
		assert_eq!(give(&mut chain, &blocks[1], proof(&blocks[1])), Ok(false));
		assert!(chain.has(&ids[1]) && chain.awaits(&ids[1]) && !chain.awaits(&ids[0]));
		assert_eq!(chain.height(), 1);
		assert!(chain.held(&ids[1]).is_none() && chain.held(&ids[0]).is_some());
		assert!(chain.block(&ids[1]).is_none());
		assert!(chain.wanted(8, &HashSet::new()).is_empty());
		// It is told of, once, with its header and its proof.
		let waiting = chain.unverified();
		let body = Body::of(&blocks[1].body);
		assert_eq!(
			waiting,
			[(ids[1], blocks[1].header, body, proof(&blocks[1]))]
		);
		assert_eq!(chain.unverified(), []);
		// The next comes, and is told to hold first: the chain does
		// not go past the one that waits.
		assert_eq!(give(&mut chain, &blocks[2], proof(&blocks[2])), Ok(false));
		assert_eq!(chain.verified(&ids[2], &proof(&blocks[2]), true), Ok(false));
		assert_eq!(chain.height(), 1);
		// A proof that is not the one that the block has says
		// nothing of it.
		assert_eq!(chain.verified(&ids[1], &[1, 2, 3], true), Ok(false));
		assert!(chain.awaits(&ids[1]));
		assert!(!chain.proven(&ids[1], &[1, 2, 3]) && chain.held(&ids[1]).is_none());
		// Its proof is found to hold, before it is applied: it is to be
		// had of the chain by others from then, once.
		assert!(chain.proven(&ids[1], &proof(&blocks[1])));
		assert!(chain.awaits(&ids[1]) && chain.held(&ids[1]).is_some());
		assert!(chain.block(&ids[1]).is_some() && chain.height() == 1);
		assert!(!chain.proven(&ids[1], &proof(&blocks[1])));
		// It holds: the chain goes on by both.
		assert_eq!(chain.verified(&ids[1], &proof(&blocks[1]), true), Ok(true));
		assert_eq!((chain.height(), chain.best()), (3, ids[2]));
		assert!(!chain.awaits(&ids[1]) && chain.held(&ids[1]).is_some());
		// Told again, it is nothing: and the chain checked none of
		// them itself.
		assert_eq!(chain.verified(&ids[1], &proof(&blocks[1]), true), Ok(false));
		assert_eq!(stated.checks.load(Ordering::Relaxed), 1);
		// One whose proof does not hold is forgotten, and told of: it
		// is wanted again, as a block is that did not hold.
		assert_eq!(give(&mut chain, &blocks[3], vec![9; 32]), Ok(false));
		assert_eq!(chain.unverified().len(), 1);
		assert!(chain.held(&ids[3]).is_none() && chain.block(&ids[3]).is_none());
		assert_eq!(
			chain.verified(&ids[3], &[9; 32], false),
			Err(Invalid::Proof)
		);
		assert!(!chain.has(&ids[3]) && !chain.awaits(&ids[3]));
		// And is to be had of it no more.
		assert!(chain.held(&ids[3]).is_none() && chain.block(&ids[3]).is_none());
		assert_eq!((chain.height(), chain.forgotten()), (3, vec![ids[3]]));
		chain
			.take_header(&blocks[4].header, blocks[4].header.time)
			.unwrap();
		assert_eq!(chain.wanted(8, &HashSet::new()), [ids[3], ids[4]]);
		// Given again, with the proof that holds.
		assert_eq!(give(&mut chain, &blocks[3], proof(&blocks[3])), Ok(false));
		assert_eq!(chain.verified(&ids[3], &proof(&blocks[3]), true), Ok(true));
		assert_eq!(chain.height(), 4);
		// With proofs that the chain is to check itself, nothing
		// waits: asking changes nothing.
		let stamped = Stamped::new(true);
		let mut chain = Chain::new(network()).proven_by(stamped);
		chain.defer_proofs();
		let id = chain
			.take_header(&blocks[0].header, blocks[0].header.time)
			.unwrap();
		assert_eq!(
			chain.take_block(&id, blocks[0].body.clone(), vec![1]).err(),
			Some(Invalid::Proof)
		);
		assert!(!chain.awaits(&id) && chain.unverified().is_empty());
	}

	/// A chain of `blocks` blocks over the store of the test `test`,
	/// which takes back four blocks and has four headers under its
	/// last in mind at the least: with the blocks, a chain of the same
	/// blocks that is all in mind, and what the first is over.
	#[allow(clippy::type_complexity)]
	fn settling(
		test: &str,
		blocks: u8,
	) -> (
		(Store, Kept<FileBackend>, PathBuf),
		(Chain, Chain),
		Vec<Block>,
		u64,
	) {
		let (mut store, kept, dir) = store(test);
		drop(kept);
		let mut kept = reopened(&dir, 4);
		let (mut ours, mut whole) = (Chain::new(network()), Chain::new(network()));
		ours.keep_undo(4);
		whole.keep_undo(4);
		ours.live = 4;
		let (mut made, mut seq) = (Vec::new(), 0);
		for memo in 1..=blocks {
			let block = mined(&ours, vec![reward(1500 * COIN, memo)]);
			assert_eq!(taken(&mut ours, &block), Ok(true));
			assert_eq!(taken(&mut whole, &block), Ok(true));
			let over = written(&mut store, &mut kept, &mut ours, &[&block], &mut seq);
			set_over(&mut ours, &over, seq);
			made.push(block);
		}
		((store, kept, dir), (ours, whole), made, seq)
	}

	#[test]
	fn chain_settles() {
		// A chain over a store has in mind the headers that it may yet
		// leave, and those after them: those far under them are kept
		// by their heights, and read when they are wanted. It is the
		// same chain to whoever asks it anything.
		let ((mut store, mut kept, dir), (mut ours, mut whole), blocks, mut seq) =
			settling("chain_settles", 80);
		let none = HashSet::new();
		// (The base was at 75 when the last block was applied: and
		// what is 32 under it is settled.)
		assert_eq!(
			(ours.floor, ours.known.len(), ours.sums.len()),
			(43, 38, 38)
		);
		assert_eq!((whole.floor, whole.known.len()), (0, 81));
		assert_eq!((ours.best(), ours.height()), (whole.best(), 80));
		for height in 0..=81 {
			assert_eq!(ours.at(height), whole.at(height));
			let header = whole.at(height).and_then(|id| whole.header(&id).copied());
			assert_eq!(ours.header_at(height), header);
		}
		// As a peer is sent them: the settled ones read together, and
		// on into those in mind.
		for from in [0, 1, 5, 36, 42, 43, 70, 79, 80, 81] {
			assert_eq!(ours.headers_from(from, 16), whole.headers_from(from, 16));
			assert_eq!(ours.headers_from(from, 1), whole.headers_from(from, 1));
		}
		assert_eq!(ours.headers_from(36, 16).len(), 16);
		// One that is settled is known, and is taken again with
		// nothing done: its block is read from the store.
		let old = &blocks[4];
		let id = old.header.id();
		assert!(ours.knows(&old.header) && ours.header(&id).is_none());
		assert_eq!(ours.take_header(&old.header, due(90)), Ok(id));
		assert!(ours.unworked(&[old.header], false, due(9)).is_empty());
		assert_eq!((ours.has(&id), ours.body(&id)), (true, whole.body(&id)));
		assert_eq!(ours.block(&id), whole.block(&id));
		let best = ours.best();
		assert_eq!(ours.ancestor(&best, 3), whole.ancestor(&best, 3));
		assert_eq!(ours.ancestor(&best, 3), Some(blocks[2].header.id()));
		assert_eq!((ours.parted(&best), ours.heaviest(&none)), (Some(80), None));
		// A header that leaves the chain after a settled one is taken
		// as any is: held to the times of the headers before it, which
		// are read, and of the work that its chain is.
		let mut short = Chain::new(network());
		for block in &blocks[..10] {
			assert_eq!(taken(&mut short, block), Ok(true));
		}
		let side = mined(&short, vec![reward(1500 * COIN, 200)]);
		let early = Header {
			time: BEGAN,
			..side.header
		};
		for chain in [&mut ours, &mut whole] {
			assert_eq!(chain.take_header(&early, due(90)), Err(Invalid::Early));
			assert_eq!(
				chain.take_header(&side.header, due(90)),
				Ok(side.header.id())
			);
		}
		let side_id = side.header.id();
		assert_eq!(taken(&mut short, &side), Ok(true));
		let next = mined(&short, vec![reward(1500 * COIN, 201)]);
		let next_id = next.header.id();
		for chain in [&mut ours, &mut whole] {
			assert_eq!(chain.take_header(&next.header, due(90)), Ok(next_id));
		}
		assert!(ours.work(&next_id).is_some());
		assert_eq!(ours.work(&next_id), whole.work(&next_id));
		assert_eq!(
			(ours.parted(&next_id), whole.parted(&next_id)),
			(Some(10), Some(10))
		);
		assert_eq!(ours.ancestor(&next_id, 11), Some(side_id));
		assert_eq!(ours.ancestor(&next_id, 7), whole.ancestor(&next_id, 7));
		assert_eq!(ours.heaviest(&none), None);
		assert!(ours.wanted(8, &none).is_empty() && ours.ways(8, &none).is_empty());
		assert!(!ours.begins_at(&next_id) && !ours.begins_at(&id));
		// It goes on, and settles more: the headers of the other chain
		// stay in mind, after the settled one that they come after.
		for memo in 81..=90 {
			let block = mined(&ours, vec![reward(1500 * COIN, memo)]);
			assert_eq!(taken(&mut ours, &block), Ok(true));
			assert_eq!(taken(&mut whole, &block), Ok(true));
			let over = written(&mut store, &mut kept, &mut ours, &[&block], &mut seq);
			set_over(&mut ours, &over, seq);
		}
		assert!(ours.floor >= 50 && ours.header(&next_id).is_some());
		assert_eq!(ours.parted(&next_id), Some(10));
		for height in 0..=90 {
			assert_eq!(ours.at(height), whole.at(height));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_settled_read() {
		// A chain is read from the headers that are not settled on, and
		// is the same chain: and from all of them, if what is settled
		// is not of the chain that the state is after.
		let ((mut store, kept, dir), (ours, whole), _, _) = settling("chain_settled_read", 80);
		let read = |store: &Store, kept: &Kept<FileBackend>| {
			super::load_with(store, kept.state(), network(), None, 4).unwrap()
		};
		let loaded = read(&store, &kept);
		// (Those that are not settled: the last 38.)
		assert_eq!((loaded.under, loaded.headers, loaded.strays), (43, 38, 0));
		assert_eq!((loaded.bodies, loaded.state), (38, Some(80)));
		let mut again = loaded.chain;
		assert_eq!((again.floor, again.told), (43, 43));
		assert_eq!((again.best(), again.base()), (ours.best(), ours.base()));
		assert_eq!(again.outputs().root(), ours.outputs().root());
		for height in 0..=81 {
			assert_eq!(again.at(height), whole.at(height));
		}
		assert_eq!(again.header_at(7), whole.header_at(7));
		// And it goes on from there.
		let block = mined(&again, vec![reward(1500 * COIN, 99)]);
		assert_eq!(taken(&mut again, &block), Ok(true));
		assert_eq!(again.height(), 81);
		assert!(
			again
				.changes()
				.iter()
				.all(|change| change.settled.len() <= 1)
		);
		// What is settled is of another chain, where the last of it
		// that is read under is: every header is then read, and all
		// are told of as settled again.
		let mut txn = store.begin();
		super::save_settled(&mut txn, (&[(42, [7; 32], Work::default())], (0, 0))).unwrap();
		txn.commit().unwrap();
		let loaded = read(&store, &kept);
		assert_eq!((loaded.under, loaded.headers, loaded.strays), (0, 80, 0));
		let mut all = loaded.chain;
		assert_eq!((all.floor, all.told, all.best()), (0, 0, ours.best()));
		let block = mined(&all, vec![reward(1500 * COIN, 99)]);
		assert_eq!(taken(&mut all, &block), Ok(true));
		let settled: Vec<u32> = (all.changes().iter())
			.flat_map(|change| change.settled.iter().map(|settled| settled.0))
			.collect();
		assert_eq!(settled, (0..44).collect::<Vec<u32>>());
		drop(kept);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_settled_read_of_another_network_refused() {
		// A store and a state that are of one network's chain, long
		// enough that some of it is settled, are not read as the chain
		// of another network: one whose first header is not theirs. A
		// node of that other network is refused them, or begins at its
		// own first header: it is not at the tip of a chain that is not
		// its network's, to go on from there and write to it.
		let ((store, kept, dir), (ours, _), _, _) =
			settling("chain_settled_read_of_another_network_refused", 80);
		let other = Network {
			named: [9; 32],
			..network()
		};
		let (first, theirs) = (other.beginning().id(), network().beginning().id());
		assert_ne!(first, theirs);
		// (What is settled at the beginning is the first header of the
		// network whose chain it is: and not the other's.)
		assert_eq!(ours.at(0), Some(theirs));
		let loaded = super::load_with(&store, kept.state(), other, None, 4);
		let read = loaded.ok().map(|loaded| {
			let chain = loaded.chain;
			(chain.at(0), chain.height(), chain.best())
		});
		assert!(
			read.is_none_or(|read| (read.0, read.1) == (Some(first), 0)),
			"the chain of another network was read as this one's: first header {:?}, where this network's is {:?}, at height {} and tip {:?}, where the other chain's tip is {:?}",
			read.and_then(|read| read.0),
			first,
			read.map_or(0, |read| read.1),
			read.map(|read| read.2),
			ours.best()
		);
		drop(kept);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_first_state_of_another_network_not_begun_with() {
		// A state that is after no block is the state that its network
		// begins with: which may be outputs of that network's own, as
		// those of a network of tests are, written to the state's file
		// before any block. A node of another network, whose chain
		// begins with none, is not begun with them: it is refused that
		// state, or begins with what its own network begins with, and
		// so takes the first block of its own network's chain.
		use crate::fill::{self, Fill};
		let dir = scratch("chain_first_state_of_another_network_not_begun_with");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let fill = Fill {
			n: 300,
			spacing: 5,
			load: 0,
		};
		let filled = Network {
			start: Some((fill::made(&fill), fill.next())),
			..network()
		};
		let (theirs, first) = (filled.beginning().id(), network().beginning().id());
		assert_ne!(theirs, first);
		let backend = FileBackend::open(&dir.join(kept::STATE_FILE)).unwrap();
		let (state, root) = fill::write(backend, &fill, &theirs, UNDO).unwrap();
		// (The state says which first header it is after: the other's.)
		assert_eq!((state.tip(), filled.outputs()), ((0, theirs), root));
		drop(state);
		let store = Store::open(&dir.join("store")).unwrap();
		// The first block of this network's chain, as any node of it
		// has it.
		let block = mined(&Chain::new(network()), vec![reward(1500 * COIN, 1)]);
		// As a node of this network opens what is there: the state,
		// with its own first header, and then the chain. (Whichever of
		// the two refuses, it is refused.)
		let read = kept::open(&dir, first, UNDO).ok().and_then(|kept| {
			let loaded = load(&store, kept.state(), network(), None).ok()?;
			let mut chain = loaded.chain;
			let begun = (chain.outputs().root(), chain.outputs().next());
			Some((begun, taken(&mut chain, &block)))
		});
		assert!(
			read.is_none_or(|read| read == ((network().outputs(), 0), Ok(true))),
			"a chain was begun with the state of another network: outputs of the root {:?} and the next position {}, where this network begins with those of the root {:?} and none; and the first block of this network's chain was taken as {:?}",
			read.map(|read| read.0.0),
			read.map_or(0, |read| read.0.1),
			network().outputs(),
			read.map(|read| read.1)
		);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_settled_left() {
		// A node goes over to a chain of more work that left its own
		// under the settled headers, by the proof of a block of it:
		// what was settled after where they part is settled again, as
		// that chain has it, and what was in mind of its own is let go.
		let given = 1500 * COIN;
		let (mut store, kept, dir) = store("chain_settled_left");
		drop(kept);
		let mut kept = reopened(&dir, 4);
		let stamped = Stamped::new(true);
		let proven = || {
			let mut chain = Chain::new(network()).proven_by(stamped.clone());
			chain.keep_undo(4);
			chain
		};
		let grow = |chain: &mut Chain, memo: u8| {
			let block = mined(chain, vec![reward(given, memo)]);
			let id = chain.take_header(&block.header, due(200)).unwrap();
			let before = chain.header_at(block.header.height - 1).unwrap();
			let proof = stamped
				.make(chain.outputs(), chain.names(), &before, &block.body, None)
				.unwrap();
			assert_eq!(
				chain.take_block(&id, block.body.clone(), proof.clone()),
				Ok(true)
			);
			(block, proof)
		};
		let (mut ours, mut rivals) = (proven(), proven());
		ours.live = 4;
		let (mut seq, mut own) = (0, Vec::new());
		for memo in 1..=80 {
			let (block, proof) = grow(&mut ours, memo);
			// (The other chain is of the same first ten blocks.)
			if memo <= 10 {
				let id = rivals.take_header(&block.header, due(200)).unwrap();
				assert_eq!(rivals.take_block(&id, block.body.clone(), proof), Ok(true));
			}
			let over = written(&mut store, &mut kept, &mut ours, &[&block], &mut seq);
			set_over(&mut ours, &over, seq);
			own.push(block);
		}
		let rival: Vec<Block> = (101..=180).map(|memo| grow(&mut rivals, memo).0).collect();
		let (tip, none) = (rival[79].header.id(), HashSet::new());
		assert_eq!((ours.floor, rivals.height()), (43, 90));
		// Its headers are taken, after the settled header that they
		// come after: and it is the chain of the most work.
		for block in &rival {
			ours.take_header(&block.header, due(200)).unwrap();
		}
		assert_eq!(ours.heaviest(&none), Some((tip, 90)));
		assert_eq!((ours.parted(&tip), ours.begins_at(&tip)), (Some(10), true));
		// (Its blocks are wanted as those of any chain: and are not
		// gone over to, where it parted under the base.)
		let first: Vec<Digest> = rival[..8].iter().map(|block| block.header.id()).collect();
		assert_eq!(ours.ways(8, &none), std::slice::from_ref(&first));
		assert_eq!(ours.wanted(8, &none), first);
		assert_eq!(
			ours.take_packed(&tip, &rivals.block(&tip).unwrap()),
			Ok(false)
		);
		let after = Outputs::from_bytes(&rivals.snapshot()).unwrap();
		assert_eq!(ours.begin_at(&tip, after), Ok(()));
		assert_eq!((ours.best(), ours.base(), ours.begun()), (tip, 90, 90));
		// From where they part on, the headers of that chain are in
		// mind, and none of its own that were.
		assert_eq!((ours.floor, ours.told, ours.known.len()), (11, 54, 80));
		assert!(ours.header(&own[60].header.id()).is_none());
		assert!(!ours.knows(&own[60].header) && ours.knows(&own[5].header));
		for height in 0..=91 {
			assert_eq!(ours.at(height), rivals.at(height), "{}", height);
		}
		assert_eq!((ours.heaviest(&none), ours.parted(&tip)), (None, Some(90)));
		assert!(ours.wanted(8, &none).is_empty() && ours.ways(8, &none).is_empty());
		// They are settled, as that chain has them, when they are
		// kept: and the chain is read as that one.
		let all: Vec<&Block> = rival.iter().collect();
		let over = written(&mut store, &mut kept, &mut ours, &all, &mut seq);
		set_over(&mut ours, &over, seq);
		assert_eq!((ours.floor, ours.known.len()), (54, 37));
		for height in 0..=91 {
			assert_eq!(ours.at(height), rivals.at(height), "{}", height);
		}
		let proofs: Arc<dyn Proofs> = stamped.clone();
		let loaded = super::load_with(&store, kept.state(), network(), Some(proofs), 4).unwrap();
		assert_eq!(
			(loaded.under, loaded.headers, loaded.state),
			(54, 37, Some(90))
		);
		let again = loaded.chain;
		assert_eq!((again.best(), again.begun()), (tip, 90));
		for height in 0..=91 {
			assert_eq!(again.at(height), rivals.at(height), "{}", height);
		}
		// One of its own that was in mind is taken again after the
		// header where they part, as a header of another chain.
		let mut ours = again;
		for block in &own[10..12] {
			let id = block.header.id();
			assert_eq!(ours.take_header(&block.header, due(200)), Ok(id));
			assert_eq!(ours.parted(&id), Some(10));
		}
		let _ = fs::remove_dir_all(&dir);
	}

	/// What a chain that has applied nothing told of as settled
	/// ([`Chain::sinks`]) is kept in `store`, with the headers of
	/// `blocks`: and `chain` is set over that.
	fn sunk(
		store: &mut Store,
		kept: &mut Kept<FileBackend>,
		chain: &mut Chain,
		blocks: &[&Block],
		settled: &super::Settled,
	) {
		let mut txn = store.begin();
		super::save_settled(&mut txn, (&settled.0, settled.1)).unwrap();
		txn.commit().unwrap();
		let mut seq = 0;
		let over = written(store, kept, chain, blocks, &mut seq);
		set_over(chain, &over, seq);
	}

	/// A chain of `count` blocks with proofs, over nothing: with its
	/// blocks, each as it is sent, and the outputs as they were after
	/// each.
	#[allow(clippy::type_complexity)]
	fn proven_chain(
		stamped: &Arc<Stamped>,
		from: &[(Block, Vec<u8>)],
		memos: impl IntoIterator<Item = u8>,
	) -> (Chain, Vec<(Block, Vec<u8>)>, Vec<Vec<u8>>) {
		let mut chain = Chain::new(network()).proven_by(stamped.clone());
		chain.keep_undo(4);
		let (mut blocks, mut snapshots) = (Vec::new(), Vec::new());
		for (block, proof) in from {
			let id = chain.take_header(&block.header, due(250)).unwrap();
			let taken = chain.take_block(&id, block.body.clone(), proof.clone());
			assert_eq!(taken, Ok(true));
		}
		for memo in memos {
			let block = mined(&chain, vec![reward(1500 * COIN, memo)]);
			let id = chain.take_header(&block.header, due(250)).unwrap();
			let before = chain.header_at(block.header.height - 1).unwrap();
			let proof = stamped
				.make(chain.outputs(), chain.names(), &before, &block.body, None)
				.unwrap();
			let taken = chain.take_block(&id, block.body.clone(), proof.clone());
			assert_eq!(taken, Ok(true));
			blocks.push((block, proof));
			snapshots.push(chain.snapshot());
		}
		(chain, blocks, snapshots)
	}

	#[test]
	fn chain_sinks() {
		// A node that has applied nothing, and takes the headers of a
		// long chain to begin from a block of it, has not all of them
		// in mind: those far under the last are settled as they come,
		// and it begins from a block as one that had them all.
		let (mut store, kept, dir) = store("chain_sinks");
		drop(kept);
		let mut kept = reopened(&dir, 4);
		let stamped = Stamped::new(true);
		let (theirs, blocks, snapshots) = proven_chain(&stamped, &[], 1..=80);
		let all: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
		let (tip, none) = (theirs.best(), HashSet::new());
		let fresh = || {
			let mut chain = Chain::new(network()).proven_by(stamped.clone());
			chain.keep_undo(4);
			chain.live = 4;
			chain
		};
		let mut ours = fresh();
		// (Over the store, as a node's chain is from when it starts:
		// one with no store settles nothing.)
		for block in &all[..40] {
			ours.take_header(&block.header, due(250)).unwrap();
		}
		assert_eq!(ours.sinks(), (Vec::new(), (0, 0)));
		sunk(
			&mut store,
			&mut kept,
			&mut ours,
			&all[..40],
			&Default::default(),
		);
		// Those more than 36 under the last: told of once, and in mind
		// until the store has them.
		let settled = ours.sinks();
		assert_eq!((settled.0.len(), settled.1), (4, (0, 0)));
		assert_eq!(ours.sinks(), (Vec::new(), (0, 0)));
		assert_eq!((ours.sunk, ours.told, ours.known.len()), (0, 4, 41));
		for block in &all[40..] {
			ours.take_header(&block.header, due(250)).unwrap();
		}
		let more = ours.sinks();
		let heights: Vec<u32> = (settled.0.iter().chain(&more.0))
			.map(|settled| settled.0)
			.collect();
		assert_eq!(heights, (0..44).collect::<Vec<u32>>());
		sunk(&mut store, &mut kept, &mut ours, &all[40..], &settled);
		assert_eq!((ours.sunk, ours.told, ours.known.len()), (4, 44, 78));
		sunk(&mut store, &mut kept, &mut ours, &[], &more);
		// The first header, which the chain is at, and those from 44
		// on: with the settled one that they come after.
		assert_eq!((ours.sunk, ours.told, ours.known.len()), (44, 44, 38));
		assert_eq!(ours.roots.len(), 1);
		assert!(ours.fresh() && ours.header(&ours.began).is_some());
		assert_eq!(super::settled_to(&Stored::of(&store)), 44);
		// It is the same chain to whoever asks of its headers: of the
		// most work, from the first header on.
		assert_eq!(ours.heaviest(&none), Some((tip, 80)));
		assert_eq!((ours.parted(&tip), ours.begins_at(&tip)), (Some(0), true));
		for height in [0, 1, 10, 43, 44, 60, 80] {
			assert_eq!(ours.ancestor(&tip, height), theirs.at(height), "{}", height);
		}
		assert_eq!(ours.ancestor(&tip, 81), None);
		let old = &all[4].header;
		assert!(ours.knows(old) && ours.header(&old.id()).is_none());
		assert_eq!(ours.take_header(old, due(250)), Ok(old.id()));
		assert!(ours.unworked(&[*old], false, due(9)).is_empty());
		// But it is at the first header, and has no block of that
		// chain: none is wanted by its header, of those that are not
		// in mind.
		assert_eq!(
			(ours.at(5), ours.header_at(5), ours.at(0)),
			(None, None, theirs.at(0))
		);
		assert!(ours.wanted(8, &none).is_empty() && ours.ways(8, &none).is_empty());
		// A header that leaves it after a settled one is taken, of
		// the work that its chain is.
		let (mut short, _, _) = proven_chain(&stamped, &blocks[..10], []);
		let side = mined(&short, vec![reward(1500 * COIN, 200)]);
		let side_id = side.header.id();
		assert_eq!(ours.take_header(&side.header, due(250)), Ok(side_id));
		assert_eq!(short.take_header(&side.header, due(250)), Ok(side_id));
		assert_eq!(ours.work(&side_id), short.work(&side_id));
		assert_eq!(
			(ours.parted(&side_id), ours.heaviest(&none)),
			(Some(0), Some((tip, 80)))
		);
		assert_eq!(ours.sinks(), (Vec::new(), (0, 0)));

		// A node that starts again has what is settled as that: and
		// reads the headers from there on.
		let proofs = || -> Option<Arc<dyn Proofs>> { Some(stamped.clone()) };
		let read = |store: &Store, kept: &Kept<FileBackend>| {
			super::load_with(store, kept.state(), network(), proofs(), 4).unwrap()
		};
		let loaded = read(&store, &kept);
		assert_eq!((loaded.under, loaded.headers, loaded.state), (44, 37, None));
		let mut again = loaded.chain;
		assert_eq!((again.sunk, again.told, again.top), (44, 44, 44));
		assert_eq!(
			(again.heaviest(&none), again.known.len()),
			(Some((tip, 80)), 38)
		);
		assert_eq!(again.ancestor(&tip, 10), theirs.at(10));
		// One that is to apply every block takes them into mind again:
		// and the blocks are wanted from the first on, and applied.
		assert!(again.raise() && again.raise());
		assert_eq!((again.sunk, again.told, again.known.len()), (0, 0, 81));
		assert!(again.roots.is_empty() && again.parted(&tip) == Some(0));
		let first: Vec<Digest> = all[..4].iter().map(|block| block.header.id()).collect();
		assert_eq!(again.wanted(4, &none), first);
		assert_eq!(again.ways(4, &none), std::slice::from_ref(&first));
		for (block, proof) in &blocks[..3] {
			let taken = again.take_block(&block.header.id(), block.body.clone(), proof.clone());
			assert_eq!(taken, Ok(true));
		}
		assert_eq!((again.height(), again.at(3)), (3, theirs.at(3)));
		assert_eq!(again.sinks(), (Vec::new(), (0, 0)));

		// And the node begins from a block of the chain: which is then
		// the chain that it keeps to, settled as far as it was.
		let target = all[75].header.id();
		let packed = body::pack(&blocks[75].0.body.clone().into(), &blocks[75].1);
		assert_eq!(ours.take_packed(&target, &packed), Ok(false));
		let after = Outputs::from_bytes(&snapshots[75]).unwrap();
		assert_eq!(ours.begin_at(&target, after), Ok(()));
		assert_eq!((ours.floor, ours.sunk, ours.base()), (44, 0, 76));
		assert_eq!((ours.best(), ours.begun()), (target, 76));
		assert!(ours.header(&ours.began).is_none() && ours.header(&side_id).is_some());
		for height in 0..=77 {
			let at = theirs.at(height).filter(|_| height <= 76);
			assert_eq!(ours.at(height), at, "{}", height);
		}
		assert_eq!(ours.parted(&side_id), Some(10));
		let mut seq = 0;
		let over = written(&mut store, &mut kept, &mut ours, &[], &mut seq);
		set_over(&mut ours, &over, seq);
		for (block, proof) in &blocks[76..] {
			let taken = ours.take_block(&block.header.id(), block.body.clone(), proof.clone());
			assert_eq!(taken, Ok(true));
		}
		assert_eq!((ours.best(), ours.height()), (tip, 80));
		let over = written(&mut store, &mut kept, &mut ours, &all[76..], &mut seq);
		set_over(&mut ours, &over, seq);
		let loaded = read(&store, &kept);
		assert_eq!((loaded.under, loaded.state), (44, Some(80)));
		assert_eq!((loaded.chain.best(), loaded.chain.floor), (tip, 44));
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_sinks_another() {
		// The chain of the most work is another, which leaves the one
		// that was settled under what is in mind: what was settled
		// after where they part is settled again, as of that chain, and
		// what is in mind of the first is let go.
		let (mut store, kept, dir) = store("chain_sinks_another");
		drop(kept);
		let mut kept = reopened(&dir, 4);
		let stamped = Stamped::new(true);
		let (theirs, blocks, _) = proven_chain(&stamped, &[], 1..=80);
		let (rivals, rival, _) = proven_chain(&stamped, &blocks[..10], 101..=200);
		let all: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
		let other: Vec<&Block> = rival.iter().map(|(block, _)| block).collect();
		let none = HashSet::new();
		let mut ours = Chain::new(network()).proven_by(stamped.clone());
		ours.keep_undo(4);
		ours.live = 4;
		sunk(&mut store, &mut kept, &mut ours, &[], &Default::default());
		for block in &all {
			ours.take_header(&block.header, due(250)).unwrap();
		}
		let settled = ours.sinks();
		sunk(&mut store, &mut kept, &mut ours, &all, &settled);
		assert_eq!(
			(ours.sunk, ours.heaviest(&none)),
			(44, Some((theirs.best(), 80)))
		);
		// The headers of the other come after the tenth, which is
		// settled: and are of more work.
		for block in &other {
			ours.take_header(&block.header, due(250)).unwrap();
		}
		assert_eq!(ours.heaviest(&none), Some((rivals.best(), 110)));
		assert_eq!(ours.known.len(), 138);
		let settled = ours.sinks();
		let heights: Vec<u32> = settled.0.iter().map(|settled| settled.0).collect();
		assert_eq!((heights, settled.1), ((11..74).collect(), (0, 0)));
		assert_eq!((ours.sunk, ours.told, ours.known.len()), (11, 74, 101));
		assert!(ours.knows(&all[5].header) && !ours.knows(&all[60].header));
		sunk(&mut store, &mut kept, &mut ours, &other, &settled);
		assert_eq!((ours.sunk, ours.known.len()), (74, 38));
		let stored = Stored::of(&store);
		assert_eq!(super::settled_to(&stored), 74);
		for height in [0, 5, 10, 11, 43, 44, 73] {
			let settled = super::Blocks::settled(&*stored, height).map(|(id, _)| id);
			assert_eq!(settled, rivals.at(height), "{}", height);
			assert_eq!(ours.ancestor(&rivals.best(), height), rivals.at(height));
		}
		// One of the first is taken again as a header of another
		// chain, after where they part: and that chain is the lesser.
		for block in &all[10..14] {
			let id = block.header.id();
			assert_eq!(ours.take_header(&block.header, due(250)), Ok(id));
		}
		assert_eq!(ours.heaviest(&none), Some((rivals.best(), 110)));
		assert_eq!(ours.sinks(), (Vec::new(), (0, 0)));
		// What is settled over where a chain has been told of is kept
		// no longer, when it is told so.
		(ours.told, ours.top) = (20, 74);
		let unsettled = ours.unsettles();
		assert_eq!((unsettled, ours.top), ((20, 74), 20));
		let mut txn = store.begin();
		super::save_settled(&mut txn, (&[], unsettled)).unwrap();
		txn.commit().unwrap();
		assert_eq!(super::settled_to(&Stored::of(&store)), 20);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_sunk_read_of_another_network_refused() {
		// A node that has applied nothing, and stopped while it took
		// the headers of its network's chain to begin from a block of
		// it, leaves a store with headers settled and a state that is
		// after no block. They are not read as headers of the chain of
		// another network, whose first header is not theirs: a node of
		// that other network is refused them, or has none of them. It
		// is not left with another network's chain as the one of the
		// most work that it knows, to begin from a block of it.
		let (mut store, kept, dir) = store("chain_sunk_read_of_another_network_refused");
		drop(kept);
		let mut kept = reopened(&dir, 4);
		let stamped = Stamped::new(true);
		let (theirs, blocks, _) = proven_chain(&stamped, &[], 1..=80);
		let all: Vec<&Block> = blocks.iter().map(|(block, _)| block).collect();
		let (tip, none) = (theirs.best(), HashSet::new());
		let mut ours = Chain::new(network()).proven_by(stamped.clone());
		ours.keep_undo(4);
		ours.live = 4;
		sunk(&mut store, &mut kept, &mut ours, &[], &Default::default());
		for block in &all {
			ours.take_header(&block.header, due(250)).unwrap();
		}
		let settled = ours.sinks();
		sunk(&mut store, &mut kept, &mut ours, &all, &settled);
		// (What is settled at the beginning is the first header of the
		// network whose chain it is: and the state is after no block.)
		let stored = Stored::of(&store);
		assert_eq!((ours.sunk, super::settled_to(&stored)), (44, 44));
		let lowest = super::Blocks::settled(&*stored, 0).map(|(id, _)| id);
		assert_eq!(lowest, Some(network().beginning().id()));
		assert_eq!(kept.state().tip().0, 0);
		let other = Network {
			named: [9; 32],
			..network()
		};
		assert_ne!(other.beginning().id(), network().beginning().id());
		let proofs: Option<Arc<dyn Proofs>> = Some(stamped.clone());
		let loaded = super::load_with(&store, kept.state(), other, proofs, 4);
		let read = loaded.ok().map(|loaded| {
			let chain = loaded.chain;
			let known = all.iter().filter(|block| chain.knows(&block.header));
			(known.count(), chain.heaviest(&none), chain.begins_at(&tip))
		});
		assert!(
			read.is_none_or(|read| read == (0, None, false)),
			"the headers of another network's chain were read as this one's: {} of its 80 are known, the header of the most work is {:?}, where the other chain's last is {:?} at the height 80, and whether the node would begin from that block is {}",
			read.map_or(0, |read| read.0),
			read.and_then(|read| read.1),
			tip,
			read.is_some_and(|read| read.2)
		);
		drop(kept);
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_pruned() {
		// The blocks of settled headers are taken out of the store,
		// some at a time, with the headers of other chains at their
		// heights: the headers of the chain stay, and the chain is as
		// it was but for the blocks.
		let ((mut store, kept, dir), (mut ours, whole), blocks, seq) = settling("chain_pruned", 80);
		let id = |at: usize| blocks[at].header.id();
		// (A block of another chain, far down: and one that is not.)
		let mut short = Chain::new(network());
		for block in &blocks[..5] {
			assert_eq!(taken(&mut short, block), Ok(true));
		}
		let side = mined(&short, vec![reward(1500 * COIN, 200)]);
		let mut long = Chain::new(network());
		for block in &blocks[..60] {
			assert_eq!(taken(&mut long, block), Ok(true));
		}
		let high = mined(&long, vec![reward(1500 * COIN, 201)]);
		let mut txn = store.begin();
		for block in [&side, &high] {
			save_header(&mut txn, &block.header).unwrap();
			save_body(&mut txn, &block.header.id(), &block.body.clone().into()).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(super::settled_count(&store), 43);
		let has = |store: &Store, id: &Digest| super::Blocks::has(&*Stored::of(store), id);
		let header = |store: &Store, block: &Block| {
			let (height, id) = (block.header.height, block.header.id());
			super::Blocks::header(&*Stored::of(store), height, &id)
		};
		assert!(has(&store, &side.header.id()) && header(&store, &side).is_some());
		// Sixteen heights at a time: and no further than is asked, or
		// than there are settled headers.
		let pruned = |store: &mut Store, upto: u32, most: u32| {
			let mut txn = store.begin();
			let pruned = super::prune(&mut txn, upto, most).unwrap();
			txn.commit().unwrap();
			pruned
		};
		let free = store.usage().free;
		assert_eq!(pruned(&mut store, 43, 16), (0, 16));
		assert!(!has(&store, &id(0)) && !has(&store, &id(14)) && has(&store, &id(15)));
		assert!(!has(&store, &side.header.id()) && header(&store, &side).is_none());
		assert!(header(&store, &blocks[3]).is_some());
		assert_eq!(pruned(&mut store, 30, 1000), (16, 30));
		assert_eq!(pruned(&mut store, 30, 1000), (30, 30));
		assert_eq!(pruned(&mut store, 1000, 1000), (30, 43));
		assert_eq!(pruned(&mut store, 1000, 1000), (43, 43));
		// (What held them is free, to be used for what is kept next:
		// the file is no shorter.)
		assert!(store.usage().free > free, "{:?}", store.usage());
		assert!(!has(&store, &id(41)) && has(&store, &id(42)) && has(&store, &id(79)));
		assert!(has(&store, &high.header.id()) && header(&store, &high).is_some());
		// The chain over the store has the headers, and not the blocks.
		set_over(&mut ours, &(Stored::of(&store), kept.snapshot()), seq);
		assert_eq!((ours.has(&id(10)), ours.body(&id(10))), (false, None));
		assert_eq!(
			(ours.has(&id(60)), ours.body(&id(60))),
			(true, whole.body(&id(60)))
		);
		assert_eq!(ours.headers_from(1, 64), whole.headers_from(1, 64));
		assert_eq!(ours.header_at(10), whole.header_at(10));
		// And is read as it was.
		let loaded = super::load_with(&store, kept.state(), network(), None, 4).unwrap();
		// (With the block of the other chain that was not far down.)
		assert_eq!((loaded.under, loaded.bodies, loaded.strays), (43, 39, 0));
		assert_eq!(
			(loaded.chain.best(), loaded.chain.at(7)),
			(ours.best(), whole.at(7))
		);
		// How many are settled, as they are told of: more, or fewer
		// where the chain left another under them.
		let entry = |height: u32| (height, [0; 32], Work::default());
		assert_eq!(super::settled_after(43, (&[], (0, 0))), 43);
		assert_eq!(
			super::settled_after(43, (&[entry(43), entry(44)], (0, 0))),
			45
		);
		assert_eq!(super::settled_after(43, (&[entry(20)], (0, 0))), 43);
		assert_eq!(super::settled_after(43, (&[entry(20)], (21, 43))), 21);
		let _ = fs::remove_dir_all(&dir);
	}

	/// A block after the last of `chain` that pays what a block is
	/// given, at the time `time`, with its work done: taken by the
	/// chain.
	fn grown_at(chain: &mut Chain, time: u64) -> Block {
		let memo = (chain.height() % 251) as u8;
		let paid = vec![reward(1500 * COIN, memo)];
		let mut block = chain.build(paid, time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 1_000_000));
		let id = chain.take_header(&block.header, time).unwrap();
		assert_eq!(chain.take_body(&id, block.body.clone()), Ok(true));
		block
	}

	#[test]
	fn chain_light() {
		// A header of a chain of no more work than is known, and of far
		// less work than a header after the best one, is not taken:
		// and its chain is weighed, with none of it kept.
		let now = BEGAN + 60_000;
		// A chain whose blocks came a second apart: far ahead of one
		// each ten minutes, and so each of more work than the last.
		let (mut theirs, mut ours) = (Chain::new(network()), Chain::new(network()));
		let mut take = |ours: &mut Chain, count: u32| {
			for _ in 0..count {
				let time = BEGAN + u64::from(theirs.height()) + 1;
				let block = grown_at(&mut theirs, time);
				ours.take_header(&block.header, now).unwrap();
			}
		};
		// And one from the first header on, whose blocks are as late as
		// a block may be: each of little work.
		let mut lates = Chain::new(network());
		let late: Vec<Header> = (1..=50)
			.map(|height| grown_at(&mut lates, now + height).header)
			.collect();
		let other = grown_at(&mut Chain::new(network()), now + 99).header;
		// While the best header is of less than four times its work,
		// such a header is taken as any: and no longer after.
		take(&mut ours, 400);
		assert_eq!(ours.take_header(&other, now), Ok(other.id()));
		take(&mut ours, 300);
		assert_eq!(ours.take_header(&late[0], now), Err(Invalid::Light));
		assert!(ours.header(&late[0].id()).is_none());
		assert!(ours.unworked(&[late[0]], false, due(9)).is_empty());
		// (It is still one that holds, where it is of the most work.)
		assert!(!lates.unworked(&[late[0]], false, due(9)).is_empty() || lates.knows(&late[0]));
		// Its chain is gone through, with the work of each header
		// added up: as it is where the headers are taken.
		let mut weighed = ours.weighs(&late[0]).unwrap();
		assert_eq!(
			(weighed.id(), weighed.height()),
			(network().beginning().id(), 0)
		);
		for header in &late {
			assert_eq!(ours.weigh(&mut weighed, header, now), Ok(header.id()));
			assert_eq!(Some(weighed.work()), lates.work(&header.id()));
		}
		assert_eq!((weighed.id(), weighed.height()), (late[49].id(), 50));
		assert!(!ours.outweighed(&weighed) && !lates.outweighed(&weighed));
		assert_eq!(ours.header(&late[49].id()), None);
		// Each is held to its place, its time and its target, by what
		// it claims: and to no more, until its work is done.
		let mut again = ours.weighs(&late[0]).unwrap();
		assert_eq!(ours.weigh(&mut again, &late[1], now), Err(Invalid::Orphan));
		let early = Header {
			time: BEGAN,
			..late[0]
		};
		assert_eq!(
			ours.weigh(&mut again.clone(), &early, now),
			Err(Invalid::Early)
		);
		assert_eq!(
			ours.weigh(&mut again.clone(), &late[0], BEGAN),
			Err(Invalid::Late)
		);
		let target = ours.target_after(&late[0].before).unwrap();
		let claims = |header: &Header| {
			let claimed = claimed(&header.work(), &header.nonce, &header.mix);
			target.met(&claimed)
		};
		// (One that claims what it did not do: found by hashing.)
		let unworked = (0..=255u8)
			.map(|mix| Header {
				mix: [mix; 32],
				..late[0]
			})
			.find(|header| header.mix != late[0].mix && claims(header))
			.unwrap();
		assert_eq!(
			ours.weigh(&mut again.clone(), &unworked, now),
			Ok(unworked.id())
		);
		assert!(ours.work_done(&late[0]) && !ours.work_done(&unworked));
		let unmet = (0..=255u8)
			.map(|mix| Header {
				mix: [mix; 32],
				..late[0]
			})
			.find(|header| !claims(header))
			.unwrap();
		assert_eq!(ours.weigh(&mut again, &unmet, now), Err(Invalid::Target));
		// A header that is not after one that is known is weighed from
		// nowhere.
		assert_eq!(ours.weighs(&late[5]), None);
	}
}
