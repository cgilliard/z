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
use crate::body::{self, Body};
use crate::consensus;
use crate::error::{Code, Error};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::{self, Header};
use crate::logic::Refused;
use crate::name;
use crate::names::{self, Names};
use crate::outputs::{self, Outputs, Record, Under};
use crate::payment::Transaction;
use crate::reach::Reach;
use crate::store::{Snapshot, Store, Txn};
use crate::target::{Schedule, Target, Work};
use crate::tree::{HEIGHT_MOST, Tree};
use crate::work::{self, Params};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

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
	// What takes it back: each output that it spends, and what the
	// names have where it puts a record.
	let next = outputs.next();
	let record = |position: &u64| outputs.record(*position).map(|record| (*position, record));
	let taken: Vec<(u64, Record)> = body.spent.iter().filter_map(record).collect();
	let named = names.was(body.named.iter().map(|(_, record)| record.name.place()));
	outputs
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
			outputs.undo(&taken, next);
			names.undo(&named);
			return Err(invalid);
		}
	}
	Ok((taken, next, named))
}

/// A network: what its chain begins from, and what it goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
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
	/// checked, which it is once and not again.
	proof: Vec<u8>,
	checked: bool,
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
/// chain, and what they are is for this to say ([`crate::proven`]).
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
/// kept ([`Change`]): the outputs and the names, and the hashes of
/// their trees on the ways up from them.
struct Pieces {
	records: Vec<(u64, Option<Record>)>,
	nodes: Vec<((u8, u64), Option<Digest>)>,
	named: Named,
	naming: Vec<((u8, u128), Option<Digest>)>,
}

impl Pieces {
	/// Those of the state `outputs` and `names`, in which the
	/// outputs at `positions` and the names at `places` may be other
	/// than they were.
	fn of(outputs: &Outputs, names: &Names, positions: &[u64], places: &[u128]) -> Self {
		// The names, and each part of their tree that is on the way
		// up from one of them.
		let named: Named = places
			.iter()
			.map(|place| (*place, names.at(*place)))
			.collect();
		let levels = 0..=name::HEIGHT;
		let ways = places
			.iter()
			.flat_map(|place| levels.clone().map(move |level| (level, *place)));
		let parts: BTreeSet<(usize, u128)> = ways
			.map(|(level, place)| (level, place.checked_shr(level as u32).unwrap_or(0)))
			.collect();
		let part = |(level, at): (usize, u128)| ((level as u8, at), names.node(level, at));
		let naming = parts.into_iter().map(part).collect();
		let record = |position: &u64| (*position, outputs.record(*position));
		let records: Vec<_> = positions.iter().map(record).collect();
		// Each part of the tree that is on the way up from one of
		// them.
		let levels = 0..=outputs::HEIGHT;
		let ways = positions
			.iter()
			.flat_map(|position| levels.clone().map(move |level| (level, *position)));
		let spots: BTreeSet<(usize, u64)> = ways
			.map(|(level, position)| (level, position.checked_shr(level as u32).unwrap_or(0)))
			.collect();
		let node = |(level, at): (usize, u64)| ((level as u8, at), outputs.node(level, at));
		Self {
			records,
			nodes: spots.into_iter().map(node).collect(),
			named,
			naming,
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
			self.outputs.undo(&applied.taken, applied.next);
			self.names.undo(&applied.named);
		}
		(self.outputs, self.names)
	}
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
/// names had where it put a record.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Applied {
	id: Digest,
	taken: Vec<(u64, Record)>,
	next: u64,
	named: Named,
}

/// What became of the state when the chain went from one block to
/// another: a block applied, a block taken back, or the chain begun
/// from a block by its proof. It is what whoever keeps the state
/// writes, so that what is kept is the state after some block, whole,
/// and is read when a node starts in the stead of every block being
/// applied again ([`save_state`], [`load`]).
#[derive(Clone, Debug, PartialEq, Eq)]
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
	/// piece by piece as it came ([`save_piece`]), which is the state
	/// from now.
	pub anew: bool,
	pub staged: bool,
	/// The height of the block that the node began from by a proof,
	/// and of the lowest block that it can go back to.
	pub begun: u32,
	pub base: u32,
	/// Each position whose output is another than it was: and the
	/// output that is there now, if one is.
	pub records: Vec<(u64, Option<Record>)>,
	/// Each part of the tree whose hash is another, by its level and
	/// its place: and the hash now, if the part is not empty.
	pub nodes: Vec<((u8, u64), Option<Digest>)>,
	/// Each place of the names whose record is another than it was,
	/// and the record that is there now, if one is: and each part of
	/// the names' tree whose hash is another.
	pub named: Named,
	pub naming: Vec<((u8, u128), Option<Digest>)>,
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
	/// The headers that are known after each.
	after: HashMap<Digest, Vec<Digest>>,
	/// The headers of the chain that is kept to, from the beginning
	/// to the base: which is the lowest block that the chain can be
	/// taken back to. What the blocks up to it did is kept no longer,
	/// or never was, if the node began from a proof after them
	/// ([`Chain::begin_at`]).
	below: Vec<Digest>,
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
	/// anew: what a store had of the state before that is not what
	/// the outputs are over.
	anew: u64,
	/// What the state was last set over, and up to which change that
	/// has it: and how many times it has been set over anything.
	over: Option<Over>,
	rebased: u64,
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

impl Network {
	/// The first header: of no block before it, with nothing spent or
	/// made.
	pub fn beginning(&self) -> Header {
		let names = Tree::new(HEIGHT_MOST, Domain::Names).root();
		let mut header = Header {
			before: [0; 32],
			height: 0,
			time: self.began,
			body: body_of(&[0; 32], &[0; 32]),
			state: state_of(&Outputs::new().root(), &names),
			statement: Reach::beginning().hash(),
			aux: self.named,
			mix: [0; 32],
			nonce: self.nonce,
		};
		// Its mix is what its work comes to, with its nonce: so that the proof of the block after it shows the
		// work of this header as of any other. It meets no target, and
		// is asked to meet none. The work is done once for a network,
		// however often its first header is asked for.
		static MADE: Mutex<Vec<(Network, Digest)>> = Mutex::new(Vec::new());
		let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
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
			kept: false,
		};
		Self {
			network,
			known: HashMap::from([(began, first)]),
			after: HashMap::new(),
			below: vec![began],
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
		let known = self.known.get(id)?;
		if let Some(body) = &known.body {
			return Some((body.clone(), known.proof.clone()));
		}
		let kept = self.blocks.as_ref().filter(|_| known.kept)?;
		body::unpack(&kept.block(id)?)
	}

	/// Whether the transactions of the block of the header `id` are
	/// had.
	pub fn has(&self, id: &Digest) -> bool {
		self.known.get(id).is_some_and(Known::had)
	}

	/// The proof of the block of the header `id`, as it came with the
	/// block: if the block is had, and has one.
	pub fn proof(&self, id: &Digest) -> Option<Vec<u8>> {
		self.read(id)
			.map(|(_, proof)| proof)
			.filter(|proof| !proof.is_empty())
	}

	/// The block of the header `id` as it is sent and kept, if its
	/// transactions are had: with its proof ([`body::pack`]).
	pub fn block(&self, id: &Digest) -> Option<Vec<u8>> {
		let known = self.known.get(id)?;
		if let Some(body) = &known.body {
			return Some(body::pack(body, &known.proof));
		}
		self.blocks.as_ref().filter(|_| known.kept)?.block(id)
	}

	/// Where the block of the header `id` is to be had from, as
	/// [`Chain::block`] gives it: for whoever would not keep the chain
	/// waiting while it is read. Nothing, too, for a block whose
	/// proof is not checked yet.
	pub fn held(&self, id: &Digest) -> Option<Held> {
		let known = self.known.get(id)?;
		if self.awaits(id) {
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
	/// header being in a message that has not been taken yet.
	pub fn unworked(&self, headers: &[Header], expected: bool) -> Vec<Header> {
		let mut worth: Vec<Header> = Vec::new();
		for header in headers {
			if self.known.contains_key(&header.id()) {
				continue;
			}
			if expected && !self.known.contains_key(&header.before) {
				worth.push(*header);
				continue;
			}
			let among = worth.iter().rev();
			let among = among.map(|before| (before.id(), before.height, before.time));
			let among = among.clone().find(|(id, ..)| *id == header.before);
			let known = self.known.get(&header.before);
			let known = known.map(|known| (header.before, known.header.height, known.header.time));
			let Some((_, height, time)) = known.or(among) else {
				continue;
			};
			let network = &self.network;
			let target = network.schedule.after(network.began, height, time);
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
		self.below.len() as u32 - 1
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
		// What is kept of the state is told of the base with the
		// change that is last.
		let base = self.base();
		if let Some(last) = self.changes.last_mut() {
			last.base = base;
		}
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
		let change = Change {
			seq: self.seq,
			from,
			to: self.best(),
			height: self.height(),
			next: self.outputs.next(),
			anew: false,
			staged: false,
			begun: self.begun,
			base: self.base(),
			records: pieces.records,
			nodes: pieces.nodes,
			named: pieces.named,
			naming: pieces.naming,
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
		match height.checked_sub(self.base() + 1) {
			None => self.below.get(height as usize).copied(),
			Some(above) => self.applied.get(above as usize).map(|applied| applied.id),
		}
	}

	/// The header of the most work that is known, and its height, if
	/// it is of more work than the chain that is kept to: but one in
	/// `spurned`, and any after one.
	pub fn heaviest(&self, spurned: &HashSet<Digest>) -> Option<(Digest, u32)> {
		let least = self.known[&self.best()].sum;
		let ahead = self.known.iter().filter(|(_, known)| known.sum > least);
		let mut ahead: Vec<(&Digest, &Known)> = ahead.collect();
		ahead.sort_by(|a, b| b.1.sum.cmp(&a.1.sum).then(a.0.cmp(b.0)));
		let led = |id: &Digest| {
			let mut at = *id;
			while !self.kept(&at) && !spurned.contains(&at) {
				at = self.known[&at].header.before;
			}
			self.kept(&at)
		};
		let found = ahead.into_iter().find(|(id, _)| led(id));
		found.map(|(id, known)| (*id, known.header.height))
	}

	/// The height at which the chain of the header `id` leaves the
	/// chain that is kept to: the height of the header itself, if it
	/// is of that chain. Nothing, for one that is not known.
	pub fn parted(&self, id: &Digest) -> Option<u32> {
		let mut at = *id;
		while !self.kept(&at) {
			at = self.known.get(&at)?.header.before;
		}
		Some(self.known[&at].header.height)
	}

	/// The header at the height `height` of the chain of the header
	/// `id`: nothing, if that is higher than `id`, or `id` is not
	/// known.
	pub fn ancestor(&self, id: &Digest, height: u32) -> Option<Digest> {
		let mut at = *id;
		loop {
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

	/// Sets the chain over what a store has of it by now: `state`,
	/// which has all that became of the state up to the change of the
	/// number `seq`, and `blocks`. What the chain had in mind and the
	/// store now has is let go: the outputs and the hashes of their
	/// tree that were put up to that change, and the blocks. They are
	/// read from the store when they are wanted.
	pub fn rebase(
		&mut self,
		state: (Arc<dyn Under>, Arc<dyn names::Under>),
		blocks: Arc<dyn Blocks>,
		seq: u64,
	) {
		// A store that has not yet the state as it was begun anew has
		// one that is not this chain's.
		if seq >= self.anew {
			self.outputs.rebase(Arc::clone(&state.0), seq);
			self.names.rebase(Arc::clone(&state.1), seq);
			self.over = Some((state.0, state.1, seq));
			self.rebased += 1;
		}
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
		self.blocks = Some(blocks);
	}

	/// How much is in mind that a store would have: outputs, names
	/// and hashes of their trees, and blocks.
	pub fn in_mind(&self) -> (usize, usize) {
		let state = self.outputs.in_mind() + self.names.in_mind();
		(state, self.held.len())
	}

	/// Sets a chain that has applied nothing at the block that a
	/// state was kept after, with that state: the outputs, and what
	/// takes back each of the last blocks, by its height. Nothing, and
	/// the chain is as it was, if they are not the state after that
	/// block: its header is not known, or does not state those
	/// outputs, or what takes a block back is not of the block of that
	/// height before it.
	fn resume(
		&mut self,
		at: &At,
		(outputs, names): (Outputs, Names),
		undo: Vec<(u32, Applied)>,
	) -> Option<()> {
		if !self.fresh() {
			return None;
		}
		let header = &self.known.get(&at.id)?.header;
		let named = names.root();
		let stated = reached(header, &outputs, &named).hash() == header.statement;
		let state = state_of(&outputs.root(), &named) == header.state;
		if header.height != at.height || outputs.next() != at.next || !stated || !state {
			return None;
		}
		// The blocks that can be taken back: the last that are kept
		// of, one after another up to that block, and no more than
		// this chain takes back.
		let mut applied: Vec<Applied> = Vec::new();
		let (mut id, mut height) = (at.id, at.height);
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
		// them, which is the base.
		let mut below = vec![id];
		while self.known.get(below.last()?)?.header.height > 0 {
			below.push(self.known[below.last()?].header.before);
		}
		below.reverse();
		if below.len() as u32 != height + 1 || below[0] != self.below[0] {
			return None;
		}
		for id in below
			.iter()
			.chain(applied.iter().map(|applied| &applied.id))
		{
			self.known.get_mut(id)?.checked = true;
		}
		self.begun = at.begun;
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

	/// The same, with outputs that are over what a store has kept of
	/// them as they came, piece by piece ([`save_piece`]): none of
	/// them is in mind, and what is kept is told only that the state
	/// is that from now.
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
		let (block, before) = (self.read(id), self.known.get(&header.before));
		let (Some((body, proof)), Some(before)) = (block, before) else {
			return Err(Invalid::Proof);
		};
		let held = match (self.trusting, self.defers && known.checked) {
			(true, _) => !proof.is_empty(),
			// Checked already, by whoever gave the block.
			(false, true) => true,
			(false, false) => proofs.check(&outputs, &before.header, header, &body, &proof),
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
		// The headers of its chain, from the beginning to it.
		let mut below = vec![*id];
		while let Some(known) = self
			.known
			.get(below.last().expect("one that was put there"))
		{
			if known.header.height == 0 {
				break;
			}
			below.push(known.header.before);
		}
		below.reverse();
		self.known
			.get_mut(id)
			.expect("a header that is known")
			.checked = true;
		let from = self.best();
		self.begun = self.known[id].header.height;
		// All of the state is another, and is all in mind until it is
		// kept: what is kept of it is written from nothing, and what a
		// store had of the state before is not under it.
		self.seq += 1;
		self.anew = self.seq;
		let (mut outputs, mut names) = (outputs.marked(), names.marked());
		outputs.restamp(self.seq);
		names.restamp(self.seq);
		(self.below, self.outputs, self.names) = (below, outputs, names);
		self.applied.clear();
		let state = &self.outputs;
		let record = |(position, record): (u64, Record)| (position, Some(record));
		let node = |((level, at), hash): ((usize, u64), Digest)| ((level as u8, at), Some(hash));
		let (records, nodes) = match staged {
			true => (Vec::new(), Vec::new()),
			false => (state.records(), state.nodes()),
		};
		// The names, which are all in mind where the state is not
		// what was kept as it came.
		let (named, naming) = match staged {
			true => (Vec::new(), Vec::new()),
			false => self.names.minded(),
		};
		let part = |((level, at), hash): ((usize, u128), Option<Digest>)| ((level as u8, at), hash);
		let change = Change {
			seq: self.seq,
			from,
			to: *id,
			height: self.begun,
			next: state.next(),
			anew: true,
			staged,
			begun: self.begun,
			base: self.begun,
			records: records.into_iter().map(record).collect(),
			nodes: nodes.into_iter().map(node).collect(),
			named,
			naming: naming.into_iter().map(part).collect(),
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
		// Its work, if that was done before it was given.
		let done = self.worked.remove(&id);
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
			let worked = done.unwrap_or_else(|| header.worked(&network.work));
			if worked != Some(claimed) {
				return Err(Invalid::Work);
			}
		}
		let known = Known {
			header: *header,
			sum: before.sum.with(&target.work()),
			body: None,
			proof: Vec::new(),
			checked: false,
			kept: false,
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
			let known = &self.known[&at];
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
			taken: taken.clone(),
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
		self.outputs.undo(&last.taken, last.next);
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
		if body.len() > body::MOST {
			return Err(Invalid::Large);
		}
		let known = self.known.get_mut(id).ok_or(Invalid::NoHeader)?;
		if known.had() {
			return Ok(false);
		}
		(known.body, known.proof) = (Some(body), proof);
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
		let mut failed = None;
		while let Err(invalid) = self.advance_once(id) {
			failed.get_or_insert(invalid);
		}
		match failed {
			Some(invalid) => Err(invalid),
			None => Ok(self.best() != was),
		}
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
				let known = self.known.get_mut(id).expect("a header that is known");
				(known.body, known.proof, known.kept) = (None, Vec::new(), false);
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
			middle: self.middle(&id),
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
			taken: taken.clone(),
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

/// What a header is under, in the store.
fn header_key(header: &Header) -> Vec<u8> {
	[&header.height.to_be_bytes()[..], &header.id()].concat()
}

/// Puts `header` in the store.
pub fn save_header(txn: &mut Txn, header: &Header) -> Result<(), Error> {
	txn.put(HEADERS_TABLE, &header_key(header), &header.to_bytes())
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
/// number ([`Chain::keep_undo`]): a week of them.
pub const UNDO: usize = 1008;

/// The tables that the state is kept in: the outputs by their
/// positions, the hashes of their tree by level and place, and what
/// takes each of the last blocks back, by its height. And what says
/// which block the state is after.
const OUTPUTS_TABLE: &str = "outputs";
const TREE_TABLE: &str = "tree";
const NAMES_TABLE: &str = "names";
const NAMED_TABLE: &str = "named";
const COMMITS_TABLE: &str = "commits";
const STATE_TABLES: [&str; 5] = [
	OUTPUTS_TABLE,
	TREE_TABLE,
	NAMES_TABLE,
	NAMED_TABLE,
	COMMITS_TABLE,
];

/// The tables of a state, of the number `number`: of the outputs and
/// of their tree, of the names and of theirs, and of which outputs
/// are commitments to names, each by its position, with the height
/// that it was made at. The last has nothing that the first has not:
/// it is kept so that the commitments that are past their time are
/// found without every output being read.
fn state_tables(number: u32) -> [String; 5] {
	STATE_TABLES.map(|name| format!("{}.{}", name, number))
}

/// Keeps in the table `commits` whether the output at `position` is a
/// commitment to a name: `record`, or none if the output is there no
/// more.
fn save_commitment(
	txn: &mut Txn,
	commits: &str,
	position: u64,
	record: Option<&Record>,
) -> Result<(), Error> {
	let key = position.to_be_bytes();
	match record.filter(|record| record.amount == 0) {
		Some(record) => txn.put(commits, &key, &record.made.to_le_bytes()),
		None => txn.delete(commits, &key).map(|_| ()),
	}
}

/// Which tables the state is in, and which a state that is coming
/// piece by piece: each by its number. When what was coming is the
/// state, its tables are the state's, and those that were are of no
/// state. So are those of what was coming and comes no more. What is
/// in tables of no state is taken out a little at a time
/// ([`sweep`]): there may be much of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Tables {
	state: u32,
	coming: u32,
}

impl Tables {
	/// Those of a store that says nothing of it.
	const FIRST: Self = Self {
		state: 0,
		coming: 1,
	};

	fn to_bytes(self) -> [u8; 8] {
		let mut bytes = [0; 8];
		bytes[..4].copy_from_slice(&self.state.to_le_bytes());
		bytes[4..].copy_from_slice(&self.coming.to_le_bytes());
		bytes
	}

	/// Those that `kept` says, as a store kept it: none, if it is not
	/// what one keeps.
	fn from_kept(kept: Option<Vec<u8>>) -> Option<Self> {
		let Some(bytes) = kept else {
			return Some(Self::FIRST);
		};
		let bytes: &[u8; 8] = bytes.as_slice().try_into().ok()?;
		let tables = Self {
			state: u32::from_le_bytes(bytes[..4].try_into().ok()?),
			coming: u32::from_le_bytes(bytes[4..].try_into().ok()?),
		};
		Some(tables).filter(|tables| tables.state < tables.coming)
	}

	/// Those of the store that `txn` is of.
	fn of(txn: &Txn) -> Result<Self, Error> {
		let kept = txn.table(STATE_TABLE)?.get(TABLES_KEY)?;
		Self::from_kept(kept).ok_or(Code::StoreCorrupt.into())
	}

	fn save(self, txn: &mut Txn) -> Result<(), Error> {
		txn.put(STATE_TABLE, TABLES_KEY, &self.to_bytes())
	}

	/// The number of the table `name`, if it is one of a state.
	fn number(name: &str) -> Option<u32> {
		let named = |table: &&str| name.strip_prefix(*table)?.strip_prefix('.');
		STATE_TABLES.iter().find_map(named)?.parse().ok()
	}
}

/// A piece of a state that is coming from other nodes, to be kept
/// until all of it has come: some of the outputs, with their
/// positions, and some hashes of the tree, with their levels and
/// places.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Piece {
	pub records: Vec<(u64, Record)>,
	pub nodes: Vec<((u8, u64), Digest)>,
	/// And some of the names, with their places, and some hashes of
	/// their tree.
	pub named: Vec<(u128, name::Record)>,
	pub naming: Vec<((u8, u128), Digest)>,
}

/// Takes every key out of the table `name`.
fn empty(txn: &mut Txn, name: &str) -> Result<(), Error> {
	for key in keys(txn, name, b"", |_| true)? {
		txn.delete(name, &key)?;
	}
	Ok(())
}

/// Puts `piece` with what the store has of a state that is coming.
pub fn save_piece(txn: &mut Txn, piece: &Piece) -> Result<(), Error> {
	let [outputs, tree, names, named, commits] = state_tables(Tables::of(txn)?.coming);
	for (position, record) in &piece.records {
		txn.put(&outputs, &position.to_be_bytes(), &record.to_bytes())?;
		if record.amount == 0 {
			save_commitment(txn, &commits, *position, Some(record))?;
		}
	}
	for ((level, place), hash) in &piece.nodes {
		txn.put(&tree, &node_key(*level, *place), hash)?;
	}
	for (place, record) in &piece.named {
		txn.put(&names, &place.to_be_bytes(), &record.to_bytes())?;
	}
	for ((level, place), hash) in &piece.naming {
		txn.put(&named, &part_key(*level, *place), hash)?;
	}
	Ok(())
}

/// Lets go of what the store has of a state that was coming: what
/// comes after is kept in other tables, and those are of no state.
pub fn unstage(txn: &mut Txn) -> Result<(), Error> {
	let mut tables = Tables::of(txn)?;
	let mut any = false;
	for name in state_tables(tables.coming) {
		any |= !txn.table(&name)?.is_empty();
	}
	if any {
		tables.coming += 1;
		tables.save(txn)?;
	}
	Ok(())
}

/// Takes out of `store` some of what is in tables of no state, no more
/// than `most` keys: whether there may be more.
pub fn sweep(store: &mut Store, most: usize) -> Result<bool, Error> {
	let names = store.table_names()?;
	let mut txn = store.begin();
	let tables = Tables::of(&txn)?;
	let of_none = |name: &&String| {
		Tables::number(name).is_some_and(|number| number != tables.state && number != tables.coming)
	};
	let mut left = most;
	for name in names.iter().filter(of_none) {
		let taken = std::cell::Cell::new(0);
		let some = keys(&txn, name, b"", |_| {
			taken.set(taken.get() + 1);
			taken.get() <= left
		})?;
		for key in &some {
			txn.delete(name, key)?;
		}
		left -= some.len();
		if left == 0 {
			break;
		}
	}
	if left < most {
		txn.commit()?;
	}
	Ok(left == 0)
}

const UNDO_TABLE: &str = "undo";
const STATE_TABLE: &str = "state";
const AT_KEY: &[u8] = b"at";
const TABLES_KEY: &[u8] = b"tables";

/// Which block the state that is kept is after: with its height, the
/// next position, and the height of the block that the node began
/// from by a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct At {
	id: Digest,
	height: u32,
	next: u64,
	begun: u32,
}

impl At {
	fn to_bytes(self) -> Vec<u8> {
		let mut bytes = self.id.to_vec();
		bytes.extend(self.height.to_le_bytes());
		bytes.extend(self.next.to_le_bytes());
		bytes.extend(self.begun.to_le_bytes());
		bytes
	}

	fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let bytes: &[u8; 48] = bytes.try_into().ok()?;
		Some(Self {
			id: bytes[..32].try_into().ok()?,
			height: u32::from_le_bytes(bytes[32..36].try_into().ok()?),
			next: u64::from_le_bytes(bytes[36..44].try_into().ok()?),
			begun: u32::from_le_bytes(bytes[44..].try_into().ok()?),
		})
	}
}

/// What a part of the tree is kept under: its level, and its place
/// with the highest byte first, so that the parts of a level are in
/// the order of their places.
fn node_key(level: u8, at: u64) -> [u8; 9] {
	let mut key = [level; 9];
	key[1..].copy_from_slice(&at.to_be_bytes());
	key
}

/// What takes a block back, as it is kept: the block's id, the next
/// position before it, and each output that it spent, with its
/// position.
/// How many bytes what the names had at a place is, as it is kept:
/// the place (16), whether there was a record (1), and the record,
/// or as many bytes of nothing.
const NAMED_BYTES: usize = 17 + name::Record::BYTES;

fn undo_bytes(id: &Digest, taken: &[(u64, Record)], next: u64, named: &Named) -> Vec<u8> {
	let mut bytes = id.to_vec();
	bytes.extend(next.to_le_bytes());
	bytes.extend((taken.len() as u32).to_le_bytes());
	for (position, record) in taken {
		bytes.extend(position.to_le_bytes());
		bytes.extend(record.to_bytes());
	}
	for (place, record) in named {
		bytes.extend(place.to_le_bytes());
		bytes.push(u8::from(record.is_some()));
		let record = record.map_or([0; name::Record::BYTES], |record| record.to_bytes());
		bytes.extend(record);
	}
	bytes
}

fn undo_from(bytes: &[u8]) -> Option<Applied> {
	let (head, rest) = bytes.split_at_checked(44)?;
	let each = 8 + Record::BYTES;
	let count = u32::from_le_bytes(head[40..].try_into().ok()?) as usize;
	let (taken, named) = rest.split_at_checked(count.checked_mul(each)?)?;
	if named.len() % NAMED_BYTES != 0 {
		return None;
	}
	let one = |bytes: &[u8]| -> Option<(u64, Record)> {
		let position = u64::from_le_bytes(bytes[..8].try_into().ok()?);
		Some((position, Record::from_bytes(&bytes[8..])?))
	};
	let had = |bytes: &[u8]| -> Option<(u128, Option<name::Record>)> {
		let place = u128::from_le_bytes(bytes[..16].try_into().ok()?);
		match bytes[16] {
			0 => Some((place, None)).filter(|_| bytes[17..].iter().all(|byte| *byte == 0)),
			1 => Some((place, Some(name::Record::from_bytes(&bytes[17..])?))),
			_ => None,
		}
	};
	Some(Applied {
		id: head[..32].try_into().ok()?,
		next: u64::from_le_bytes(head[32..40].try_into().ok()?),
		taken: taken.chunks_exact(each).map(one).collect::<Option<_>>()?,
		named: named
			.chunks_exact(NAMED_BYTES)
			.map(had)
			.collect::<Option<_>>()?,
	})
}

/// The key of a part of the names' tree: its level, and its place.
fn part_key(level: u8, at: u128) -> [u8; 17] {
	let mut key = [0; 17];
	key[0] = level;
	key[1..].copy_from_slice(&at.to_be_bytes());
	key
}

/// Every key of the table `name` from `start` on, while `wanted` says
/// so of it.
fn keys(
	txn: &Txn,
	name: &str,
	start: &[u8],
	wanted: impl Fn(&[u8]) -> bool,
) -> Result<Vec<Vec<u8>>, Error> {
	let mut keys = Vec::new();
	txn.table(name)?.scan(start, &mut |key, _| {
		let keep = wanted(key);
		if keep {
			keys.push(key.to_vec());
		}
		keep
	})?;
	Ok(keys)
}

/// Puts in the store what became of the state: so that what the store
/// has of the state is the state after the block that `change` came
/// to. It is to be the change after the one that was last put there:
/// the store's state is after the block that this one is from, or
/// there is none yet, or this one begins it anew. Otherwise nothing is
/// written, and the store is told of as not what it should be.
pub fn save_state(txn: &mut Txn, change: &Change) -> Result<(), Error> {
	let at = txn.table(STATE_TABLE)?.get(AT_KEY)?;
	let at = at.map(|bytes| At::from_bytes(&bytes).ok_or(Code::StoreCorrupt));
	let at = at.transpose()?;
	let follows = at.is_none_or(|at| at.id == change.from);
	if !follows && !change.anew {
		return Err(Code::StoreCorrupt.into());
	}
	// Begun anew: what was kept of the state is let go. If the state
	// after is what came piece by piece, the tables that it came to
	// are the state's from now, and those that were are of no state.
	let mut tables = Tables::of(txn)?;
	if change.anew {
		empty(txn, UNDO_TABLE)?;
		match change.staged {
			true => {
				tables = Tables {
					state: tables.coming,
					coming: tables.coming + 1,
				};
				tables.save(txn)?;
			}
			false => {
				for name in state_tables(tables.state) {
					empty(txn, &name)?;
				}
			}
		}
	}
	let [outputs, tree, names, named, commits] = state_tables(tables.state);
	for (place, record) in &change.named {
		let key = place.to_be_bytes();
		match record {
			Some(record) => txn.put(&names, &key, &record.to_bytes())?,
			None => {
				txn.delete(&names, &key)?;
			}
		}
	}
	for ((level, place), hash) in &change.naming {
		let key = part_key(*level, *place);
		match hash {
			Some(hash) => txn.put(&named, &key, hash)?,
			None => {
				txn.delete(&named, &key)?;
			}
		}
	}
	for (position, record) in &change.records {
		let key = position.to_be_bytes();
		match record {
			Some(record) => txn.put(&outputs, &key, &record.to_bytes())?,
			None => {
				txn.delete(&outputs, &key)?;
			}
		}
		save_commitment(txn, &commits, *position, record.as_ref())?;
	}
	for ((level, place), hash) in &change.nodes {
		let key = node_key(*level, *place);
		match hash {
			Some(hash) => txn.put(&tree, &key, hash)?,
			None => {
				txn.delete(&tree, &key)?;
			}
		}
	}
	// What takes the block back, if it was applied: or the block after
	// it taken back, and what did that kept no longer. And nothing of
	// a block at or under the base.
	match &change.undo {
		Some((taken, next, named)) => {
			let bytes = undo_bytes(&change.to, taken, *next, named);
			txn.put(UNDO_TABLE, &change.height.to_be_bytes(), &bytes)?;
		}
		None if !change.anew => {
			let after = change.height.saturating_add(1);
			txn.delete(UNDO_TABLE, &after.to_be_bytes())?;
		}
		None => {}
	}
	let base = change.base.to_be_bytes();
	for key in keys(txn, UNDO_TABLE, b"", |key| key <= &base[..])? {
		txn.delete(UNDO_TABLE, &key)?;
	}
	let at = At {
		id: change.to,
		height: change.height,
		next: change.next,
		begun: change.begun,
	};
	txn.put(STATE_TABLE, AT_KEY, &at.to_bytes())
}

/// What a store has of the state and of the blocks, as one commit
/// left it: read where it is wanted, and never all of it. A store
/// that cannot be read is not one that a node goes on with, and
/// whoever reads from it stops there.
pub struct Stored {
	store: Snapshot,
	/// The tables that the outputs and their tree are in, and the
	/// names and theirs.
	tables: [String; 5],
	/// And those that a state that is coming piece by piece is in.
	coming: [String; 5],
	/// The hashes of the trees that were read, or found not to be
	/// there: by which tree, level and place. What one commit left
	/// is never other than it was, so what was read once is not read
	/// again: and the same hashes are wanted over and over, those
	/// near the top of a tree by every step of it.
	parts: Mutex<HashMap<(bool, u8, u128), Option<Digest>>>,
}

/// How many hashes of the trees a reader of the store keeps in mind,
/// at the most: some three megabytes. With so many, it lets them all
/// go.
const PARTS_KEPT: usize = 1 << 15;

/// What a store has of a state that is coming piece by piece
/// ([`save_piece`]), as one commit left it: which is read as the
/// state is, and is the state once all of it has come and a chain has
/// begun from it ([`Chain::begin_over`]).
pub struct Staged(Arc<Stored>);

impl Stored {
	/// What `store` has, as its last commit left it.
	pub fn of(store: &Store) -> Arc<Self> {
		let store = store.reader().snapshot();
		let kept = store
			.table(STATE_TABLE)
			.and_then(|table| table.get(TABLES_KEY));
		let kept = kept.unwrap_or_else(|err| unread(&err));
		let tables = Tables::from_kept(kept);
		let tables = tables.unwrap_or_else(|| unread(&Code::StoreCorrupt.into()));
		Arc::new(Self {
			store,
			tables: state_tables(tables.state),
			coming: state_tables(tables.coming),
			parts: Mutex::default(),
		})
	}

	/// The hash at `key` of a tree in the tables `of`, which `read`
	/// reads: from mind, if it was read before. (Of the tables of the
	/// state alone: those of one that is coming are read as they are.)
	fn part_kept(
		&self,
		of: &[String; 5],
		key: (bool, u8, u128),
		read: impl FnOnce() -> Option<Digest>,
	) -> Option<Digest> {
		if !std::ptr::eq(of, &self.tables) {
			return read();
		}
		let kept = || self.parts.lock().unwrap_or_else(PoisonError::into_inner);
		if let Some(hash) = kept().get(&key) {
			return *hash;
		}
		// Read with nothing held: two that want it at once both read
		// it.
		let hash = read();
		let mut parts = kept();
		if parts.len() >= PARTS_KEPT {
			parts.clear();
		}
		parts.insert(key, hash);
		hash
	}

	/// Writes the file of the store to `to`
	/// ([`Snapshot::copy_file`]).
	#[cfg(test)]
	pub fn copy_file(&self, to: &std::path::Path) -> Result<(), Error> {
		self.store.copy_file(to)
	}

	/// What it has of a state that is coming.
	pub fn staged(self: &Arc<Self>) -> Arc<Staged> {
		Arc::new(Staged(Arc::clone(self)))
	}

	/// The value of `key` in the table `name`.
	fn get(&self, name: &str, key: &[u8]) -> Option<Vec<u8>> {
		let table = self.store.table(name).unwrap_or_else(|err| unread(&err));
		table.get(key).unwrap_or_else(|err| unread(&err))
	}

	/// Gives `visit` each key of the table `name` from `start` on,
	/// with its value, for as long as it says to go on.
	fn scan(&self, name: &str, start: &[u8], visit: &mut dyn FnMut(&[u8], &[u8]) -> bool) {
		let table = self.store.table(name).unwrap_or_else(|err| unread(&err));
		table.scan(start, visit).unwrap_or_else(|err| unread(&err));
	}

	/// The output at `position`, in the tables `of`.
	fn record_in(&self, of: &[String; 5], position: u64) -> Option<Record> {
		let kept = self.get(&of[0], &position.to_be_bytes())?;
		Some(Record::from_bytes(&kept).unwrap_or_else(|| unread(&Code::StoreCorrupt.into())))
	}

	fn node_in(&self, of: &[String; 5], level: usize, place: u64) -> Option<Digest> {
		self.part_kept(of, (false, level as u8, u128::from(place)), || {
			let kept = self.get(&of[1], &node_key(level as u8, place))?;
			Some(
				kept.try_into()
					.unwrap_or_else(|_| unread(&Code::StoreCorrupt.into())),
			)
		})
	}

	fn records_in(
		&self,
		of: &[String; 5],
		from: u64,
		until: u64,
		visit: &mut dyn FnMut(u64, Record),
	) {
		self.scan(&of[0], &from.to_be_bytes(), &mut |key, value| {
			let position = <[u8; 8]>::try_from(key).map(u64::from_be_bytes);
			match (position, Record::from_bytes(value)) {
				(Ok(position), Some(_)) if position >= until => false,
				(Ok(position), Some(record)) => {
					visit(position, record);
					true
				}
				_ => unread(&Code::StoreCorrupt.into()),
			}
		});
	}

	fn commitments_in(&self, of: &[String; 5], visit: &mut dyn FnMut(u64, u32) -> bool) {
		self.scan(&of[4], b"", &mut |key, value| {
			let position = <[u8; 8]>::try_from(key).map(u64::from_be_bytes);
			let made = <[u8; 4]>::try_from(value).map(u32::from_le_bytes);
			match (position, made) {
				(Ok(position), Ok(made)) => visit(position, made),
				_ => unread(&Code::StoreCorrupt.into()),
			}
		});
	}

	fn nodes_in(&self, of: &[String; 5], visit: &mut dyn FnMut((usize, u64), Digest)) {
		self.scan(&of[1], b"", &mut |key, value| {
			let place = key
				.get(1..)
				.and_then(|place| <[u8; 8]>::try_from(place).ok());
			match (key.first(), place, Digest::try_from(value)) {
				(Some(level), Some(place), Ok(hash)) => {
					visit((usize::from(*level), u64::from_be_bytes(place)), hash);
					true
				}
				_ => unread(&Code::StoreCorrupt.into()),
			}
		});
	}
}

/// Stops the thread that could not read the store.
fn unread(err: &Error) -> ! {
	panic!("the store could not be read: {}", err)
}

impl Under for Stored {
	fn record(&self, position: u64) -> Option<Record> {
		self.record_in(&self.tables, position)
	}

	fn node(&self, level: usize, place: u64) -> Option<Digest> {
		self.node_in(&self.tables, level, place)
	}

	fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
		self.records_in(&self.tables, from, until, visit);
	}

	fn nodes(&self, visit: &mut dyn FnMut((usize, u64), Digest)) {
		self.nodes_in(&self.tables, visit);
	}

	fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
		self.commitments_in(&self.tables, visit);
	}
}

impl Stored {
	/// The record of the name at `place`, in the tables `of`.
	fn name_in(&self, of: &[String; 5], place: u128) -> Option<name::Record> {
		let kept = self.get(&of[2], &place.to_be_bytes())?;
		let record = name::Record::from_bytes(&kept);
		Some(record.unwrap_or_else(|| unread(&Code::StoreCorrupt.into())))
	}

	fn part_in(&self, of: &[String; 5], level: usize, place: u128) -> Option<Digest> {
		self.part_kept(of, (true, level as u8, place), || {
			let kept = self.get(&of[3], &part_key(level as u8, place))?;
			Some(
				kept.try_into()
					.unwrap_or_else(|_| unread(&Code::StoreCorrupt.into())),
			)
		})
	}

	fn names_in(
		&self,
		of: &[String; 5],
		from: u128,
		last: u128,
		visit: &mut dyn FnMut(u128, name::Record),
	) {
		self.scan(&of[2], &from.to_be_bytes(), &mut |key, value| {
			let place = <[u8; 16]>::try_from(key).map(u128::from_be_bytes);
			match (place, name::Record::from_bytes(value)) {
				(Ok(place), Some(_)) if place > last => false,
				(Ok(place), Some(record)) => {
					visit(place, record);
					true
				}
				_ => unread(&Code::StoreCorrupt.into()),
			}
		});
	}
}

impl names::Under for Stored {
	fn record(&self, place: u128) -> Option<name::Record> {
		self.name_in(&self.tables, place)
	}

	fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.part_in(&self.tables, level, place)
	}

	fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, name::Record)) {
		self.names_in(&self.tables, from, last, visit);
	}
}

impl names::Under for Staged {
	fn record(&self, place: u128) -> Option<name::Record> {
		self.0.name_in(&self.0.coming, place)
	}

	fn node(&self, level: usize, place: u128) -> Option<Digest> {
		self.0.part_in(&self.0.coming, level, place)
	}

	fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, name::Record)) {
		self.0.names_in(&self.0.coming, from, last, visit);
	}
}

impl Under for Staged {
	fn record(&self, position: u64) -> Option<Record> {
		self.0.record_in(&self.0.coming, position)
	}

	fn node(&self, level: usize, place: u64) -> Option<Digest> {
		self.0.node_in(&self.0.coming, level, place)
	}

	fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
		self.0.records_in(&self.0.coming, from, until, visit);
	}

	fn nodes(&self, visit: &mut dyn FnMut((usize, u64), Digest)) {
		self.0.nodes_in(&self.0.coming, visit);
	}

	fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
		self.0.commitments_in(&self.0.coming, visit);
	}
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

/// Which block a state that was kept is after, and what takes back
/// each of the last blocks that this is kept of, by its height, the
/// highest last.
type State = (At, Vec<(u32, Applied)>);

/// What the store has of that, if it has a state.
fn load_state(store: &Store) -> Result<Option<State>, Error> {
	let Some(at) = store.table(STATE_TABLE)?.get(AT_KEY)? else {
		return Ok(None);
	};
	let at = At::from_bytes(&at).ok_or(Code::StoreCorrupt)?;
	let (mut whole, mut undo) = (true, Vec::new());
	store.table(UNDO_TABLE)?.scan(b"", &mut |key, value| {
		let height = <[u8; 4]>::try_from(key).map(u32::from_be_bytes);
		match (height, undo_from(value)) {
			(Ok(height), Some(applied)) => undo.push((height, applied)),
			_ => whole = false,
		}
		whole
	})?;
	if !whole {
		return Err(Code::StoreCorrupt.into());
	}
	Ok(Some((at, undo)))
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
	/// The height of the block that the state was kept after, if the
	/// store had the state: the blocks up to it were not applied
	/// again, and those that the store has after it were.
	pub state: Option<u32>,
}

/// The chain of `network` that the store has: its beginning alone, if
/// the store has none. The headers were held to the rules when they
/// were put there, and their work is not done again; the transactions
/// of each block are applied again, and so held to the rules again:
/// but for their proofs, which were checked when they were kept, and
/// of which it is only seen that each block has one, if `proofs` says
/// that blocks are to.
pub fn load(
	store: &Store,
	network: Network,
	proofs: Option<Arc<dyn Proofs>>,
	undo: usize,
) -> Result<Loaded, Error> {
	let mut chain = Chain::new(network);
	(chain.proofs, chain.trusting, chain.undo) = (proofs, true, undo);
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
	// The chain is over what the store has: the outputs and their
	// tree, which are read where they are wanted, and the blocks,
	// which are known to be there and are read when they are wanted.
	let stored = Stored::of(store);
	chain.blocks = Some(stored.clone());
	let bodies = store.table(BODIES_TABLE)?;
	for id in &taken {
		if bodies.value_len(id)?.is_some() {
			chain.known.get_mut(id).ok_or(Code::Fault)?.kept = true;
		}
	}
	// The state, as it was kept: the chain is then at the block that
	// it is after, with no block applied to come to it.
	let mut state = None;
	match load_state(store)? {
		Some((at, undo)) => {
			let outputs = Outputs::over(at.next, stored.clone());
			let state_kept = (outputs, Names::over(stored.clone()));
			chain
				.resume(&at, state_kept, undo)
				.ok_or(Code::StoreCorrupt)?;
			state = Some(at.height);
		}
		None => {
			chain.outputs = Outputs::over(0, stored.clone());
			chain.names = Names::over(stored.clone());
		}
	}
	// The blocks that the store has after that one are applied, as
	// any are: the lowest first, so that a block is applied after the
	// block before it, and one that does not hold is found not to by
	// itself.
	let height = |id: &Digest| chain.header(id).map_or(0, |header| header.height);
	let mut by_height: Vec<Digest> = taken.iter().filter(|id| chain.has(id)).copied().collect();
	by_height.sort_by_key(|id| (height(id), *id));
	for id in &by_height {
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
	Ok(Loaded {
		headers: taken.len(),
		bodies: taken.iter().filter(held).count(),
		strays,
		bad,
		state,
		chain,
	})
}

#[cfg(test)]
pub(crate) mod test {
	use crate::body::{self, Body};
	use crate::chain::Proofs;
	use crate::chain::{
		AHEAD, Block, COIN, Chain, Invalid, Network, Piece, Stored, UNDO, body_of, forget_body,
		load, save_body, save_header, save_piece, save_state, state_of, subsidy, sweep, unstage,
	};
	use crate::hash::Digest;
	use crate::header::Header;
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::outputs::{Outputs, Under};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{Condition, Policy, Shown, Spend};
	use crate::signature::Secret;
	use crate::store::Store;
	use crate::sync::{named_nodes, named_top};
	use crate::target::{Schedule, Target, Work};
	use crate::testing::scratch;
	use crate::work::{Params, claimed};
	use std::collections::HashSet;
	use std::fs;
	use std::path::PathBuf;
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
	}

	impl Stamped {
		pub(crate) fn new(takes: bool) -> Arc<Self> {
			Arc::new(Self {
				checks: AtomicUsize::new(0),
				takes,
				made: Mutex::new(Vec::new()),
				room: AtomicUsize::new(0),
				asked: Mutex::new(Vec::new()),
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
			Some(room.min(pooled.len())).filter(|_| room > 0)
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
		let empty = load(&store, network(), None, UNDO).unwrap();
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
		let loaded = load(&store, network(), None, UNDO).unwrap();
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
		let loaded = load(&store, network(), None, UNDO).unwrap();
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
			named: [1; 32],
			..network()
		};
		let loaded = load(&store, elsewhere, None, UNDO).unwrap();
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
		let loaded = load(&store, network(), None, UNDO).unwrap();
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
		let (mut store, dir) = store("chain_proofs");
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
		let loaded = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
		assert_eq!((loaded.chain.best(), loaded.bodies), (second_id, 3));
		assert_eq!(stamped.checks.load(Ordering::Relaxed), 0);
		assert!(loaded.bad.is_empty());
		let mut txn = store.begin();
		save_body(&mut txn, &second_id, &Body::of(&second.body)).unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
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
		let (mut store, dir) = store("chain_begun");
		let mut txn = store.begin();
		for block in blocks.iter().chain([&fifth]) {
			save_header(&mut txn, &block.header).unwrap();
		}
		for kept in [fourth, id] {
			super::save_encoded(&mut txn, &kept, &ours.block(&kept).unwrap()).unwrap();
		}
		// And the state, as it became when the chain began from the
		// fourth block and when it took the fifth.
		let changes = ours.changes();
		assert_eq!(changes.len(), 2);
		assert!(changes[0].anew && !changes[1].anew);
		assert_eq!(
			(changes[0].to, changes[0].height, changes[0].begun),
			(fourth, 4, 4)
		);
		assert_eq!(changes[0].records.len(), 4);
		assert_eq!(changes[0].undo, None);
		for change in &changes {
			save_state(&mut txn, change).unwrap();
		}
		txn.commit().unwrap();
		stamped.checks.store(0, Ordering::Relaxed);
		let loaded = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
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
		let short = load(&store, network(), Some(stamped.clone()), 0)
			.unwrap()
			.chain;
		assert_eq!((short.height(), short.base(), short.begun()), (5, 5, 4));
		assert_eq!(loaded.chain.begun(), 4);
		assert_eq!(loaded.chain.outputs().root(), theirs.outputs().root());
		assert_eq!(stamped.checks.load(Ordering::Relaxed), 0);
		// A node that begins anew from another block has nothing kept
		// of the state that it had: what is written is all of the
		// state after that one.
		let mut txn = store.begin();
		let mut anew = changes[0].clone();
		anew.records.truncate(1);
		anew.nodes.clear();
		save_state(&mut txn, &anew).unwrap();
		let rows = |name: &str| super::keys(&txn, name, b"", |_| true).unwrap().len();
		assert_eq!((rows("outputs.0"), rows("tree.0"), rows("undo")), (1, 0, 0));
		drop(txn);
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
			assert_eq!(
				had.as_ref(),
				Some(&snapshots[height]).filter(|_| height >= 4)
			);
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
		let (mut store, dir) = store("chain_state");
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
		// the outputs that are others than they were, each part of the
		// tree on the way up from one, and what takes the block back.
		let changes = ours.changes();
		assert_eq!(changes.len(), 4);
		assert!(ours.changes().is_empty());
		assert_eq!(changes[0].from, network().beginning().id());
		let last = &changes[3];
		let ends = (blocks[2].header.id(), blocks[3].header.id());
		assert_eq!((last.from, last.to, last.height), (ends.0, ends.1, 4));
		assert_eq!(
			(last.next, last.anew, last.begun, last.base),
			(5, false, 0, 0)
		);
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
		assert!(last.nodes.contains(&((41, 0), Some(ours.outputs().root()))));
		assert!(last.nodes.contains(&((0, 1), None)));
		assert_eq!(
			last.nodes
				.iter()
				.filter(|((level, _), _)| *level == 0)
				.count(),
			3
		);

		// Kept, with the headers and no block: and read.
		let mut txn = store.begin();
		for block in &blocks {
			save_header(&mut txn, &block.header).unwrap();
		}
		for change in &changes {
			save_state(&mut txn, change).unwrap();
		}
		// A change that is not the one after what is kept is not
		// written.
		assert!(save_state(&mut txn, &changes[1]).is_err());
		txn.commit().unwrap();
		let same = |read: &Chain, ours: &Chain| {
			assert_eq!((read.height(), read.best()), (ours.height(), ours.best()));
			let (had, have) = (read.outputs(), ours.outputs());
			assert_eq!((had.root(), had.next()), (have.root(), have.next()));
			for position in 0..have.next() + 1 {
				assert_eq!(had.record(position), have.record(position));
				assert_eq!(had.beside(position), have.beside(position));
			}
			assert_eq!(had.nodes(), have.nodes());
		};
		let loaded = load(&store, network(), None, UNDO).unwrap();
		assert_eq!((loaded.headers, loaded.bodies, loaded.strays), (4, 0, 0));
		assert_eq!(loaded.state, Some(4));
		let mut read = loaded.chain;
		same(&read, &ours);
		assert_eq!((read.base(), read.begun()), (0, 0));
		assert!(read.changes().is_empty());
		// One that keeps what takes back fewer blocks goes back no
		// further than those.
		let short = load(&store, network(), None, 3).unwrap().chain;
		same(&short, &ours);
		assert_eq!(short.base(), 1);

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
		for change in &changes {
			save_state(&mut txn, change).unwrap();
		}
		txn.commit().unwrap();
		let again = load(&store, network(), None, UNDO).unwrap().chain;
		same(&again, &other);
		// What takes back the blocks that it has is what is kept: the
		// six of this chain, and none of the one that was left.
		let txn = store.begin();
		let kept = super::keys(&txn, "undo", b"", |_| true).unwrap();
		let heights: Vec<Vec<u8>> = (1u32..=6)
			.map(|height| height.to_be_bytes().to_vec())
			.collect();
		assert_eq!(kept, heights);
		assert_eq!(
			super::keys(&txn, "outputs.0", b"", |_| true).unwrap().len(),
			6
		);
		drop(txn);

		// A state that is not the state after its block is none: the
		// store is not as it was left, and no chain is read from it.
		let mut txn = store.begin();
		txn.put("state", b"at", b"no state").unwrap();
		txn.commit().unwrap();
		assert!(load(&store, network(), None, UNDO).is_err());
		let mut txn = store.begin();
		let mut at = super::At {
			id: other.best(),
			height: 6,
			next: 9,
			begun: 0,
		};
		txn.put("state", b"at", &at.to_bytes()).unwrap();
		txn.commit().unwrap();
		assert!(load(&store, network(), None, UNDO).is_err());
		at.next = other.outputs().next();
		at.id = blocks[3].header.id();
		let mut txn = store.begin();
		txn.put("state", b"at", &at.to_bytes()).unwrap();
		txn.commit().unwrap();
		assert!(load(&store, network(), None, UNDO).is_err());
		let _ = fs::remove_dir_all(&dir);
	}

	#[test]
	fn chain_staged() {
		// Outputs that come piece by piece are kept beside the state
		// that a node has, and are the state when it begins from them:
		// with none of them in mind.
		let given = 1500 * COIN;
		let (mut store, dir) = store("chain_staged");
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
		// the outputs after the fourth block is kept, some at a time.
		let mut ours = proven();
		let mut txn = store.begin();
		for block in &blocks {
			ours.take_header(&block.header, due(12)).unwrap();
			save_header(&mut txn, &block.header).unwrap();
		}
		txn.commit().unwrap();
		let (third, fourth) = (&after[2], &after[3]);
		let narrow = |((level, place), hash): ((usize, u64), Digest)| ((level as u8, place), hash);
		let pieces = |outputs: &Outputs| {
			let (records, nodes) = (outputs.records(), outputs.nodes());
			let nodes: Vec<_> = nodes.into_iter().map(narrow).collect();
			let (some, rest) = nodes.split_at(nodes.len() / 2);
			let first = Piece {
				nodes: some.to_vec(),
				..Piece::default()
			};
			let second = Piece {
				records,
				nodes: rest.to_vec(),
				..Piece::default()
			};
			[first, second]
		};
		let stage = |store: &mut Store, outputs: &Outputs| {
			for piece in pieces(outputs) {
				let mut txn = store.begin();
				save_piece(&mut txn, &piece).unwrap();
				txn.commit().unwrap();
			}
			Stored::of(store)
		};
		let stored = stage(&mut store, third);
		let over = Outputs::over(third.next(), stored.staged());
		assert_eq!(
			(over.root(), over.records()),
			(third.root(), third.records())
		);
		// The state that the node has is not that: it has none.
		assert_eq!((stored.record(0), stored.node(0, 0)), (None, None));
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
		drop(stored);
		let mut txn = store.begin();
		unstage(&mut txn).unwrap();
		txn.commit().unwrap();
		let staged = Stored::of(&store).staged();
		assert_eq!((staged.record(0), staged.node(0, 0)), (None, None));
		drop(staged);
		let stored = stage(&mut store, fourth);
		let over = Outputs::over(fourth.next(), stored.staged());
		assert_eq!(over.in_mind(), 0);
		assert_eq!(ours.begin_over(&id(3), (over, Names::new())), Ok(()));
		assert_eq!((ours.height(), ours.base(), ours.best()), (4, 4, id(3)));
		assert_eq!(ours.outputs().root(), fourth.root());
		assert_eq!(ours.in_mind().0, 0);
		// What is to be kept says only that they are the state now.
		let changes = ours.changes();
		assert_eq!(changes.len(), 1);
		let change = &changes[0];
		assert!(change.anew && change.staged && change.undo.is_none());
		assert!(change.records.is_empty() && change.nodes.is_empty());
		assert_eq!((change.to, change.height, change.next), (id(3), 4, 5));
		drop(stored);
		let mut txn = store.begin();
		save_state(&mut txn, change).unwrap();
		txn.commit().unwrap();
		let stored = Stored::of(&store);
		assert_eq!(stored.record(0), fourth.record(0));
		assert_eq!((stored.record(1), stored.record(5)), (None, None));
		assert_eq!(stored.node(41, 0), Some(fourth.root()));
		let staged = stored.staged();
		assert_eq!((staged.record(0), staged.node(41, 0)), (None, None));
		drop(staged);
		ours.rebase((stored.clone(), stored.clone()), stored.clone(), change.seq);
		assert_eq!(ours.in_mind().0, 0);
		assert_eq!(ours.outputs().records(), fourth.records());
		// It goes on from there, and is read from the store as it was
		// left: begun from that block.
		let packed = theirs.block(&id(4)).unwrap();
		assert_eq!(ours.take_packed(&id(4), &packed), Ok(true));
		let mut seq = 0;
		drop(stored);
		let stored = kept(&mut store, &mut ours, &[&blocks[3], &blocks[4]], &mut seq);
		assert_eq!(stored.record(6), after[4].record(6));
		drop(stored);
		let read = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
		assert_eq!(read.state, Some(5));
		let read = read.chain;
		assert_eq!((read.height(), read.base(), read.begun()), (5, 4, 4));
		assert_eq!(read.outputs().root(), theirs.outputs().root());
		assert_eq!(read.outputs().records(), theirs.outputs().records());
		assert_eq!(read.in_mind().0, 0);
		drop(read);
		// A state that comes after is kept beside that one in its
		// turn: and when it is the state, the one before is of no
		// state.
		let rows = |txn: &crate::store::Txn, name: &str| {
			super::keys(txn, name, b"", |_| true).unwrap().len()
		};
		let mut txn = store.begin();
		// (The first that came, and was let go, is still there.)
		assert_eq!((rows(&txn, "outputs.0"), rows(&txn, "outputs.1")), (0, 3));
		assert_eq!((rows(&txn, "outputs.2"), rows(&txn, "outputs.3")), (5, 0));
		assert_eq!(rows(&txn, "undo"), 1);
		for piece in pieces(fourth) {
			save_piece(&mut txn, &piece).unwrap();
		}
		assert_eq!((rows(&txn, "outputs.2"), rows(&txn, "outputs.3")), (5, 4));
		let mut anew = change.clone();
		anew.from = id(4);
		save_state(&mut txn, &anew).unwrap();
		assert_eq!((rows(&txn, "outputs.2"), rows(&txn, "outputs.3")), (5, 4));
		assert_eq!(rows(&txn, "undo"), 0);
		// And what was coming and comes no more is of none: what
		// comes after is kept apart from it.
		save_piece(&mut txn, &pieces(&after[4])[1]).unwrap();
		assert_eq!(rows(&txn, "outputs.4"), 5);
		unstage(&mut txn).unwrap();
		unstage(&mut txn).unwrap();
		save_piece(&mut txn, &pieces(third)[1]).unwrap();
		assert_eq!((rows(&txn, "outputs.4"), rows(&txn, "outputs.5")), (5, 3));
		assert_eq!(rows(&txn, "outputs.6"), 0);
		txn.commit().unwrap();
		let stored = Stored::of(&store);
		let mut records = Vec::new();
		stored.records(0, u64::MAX, &mut |position, record| {
			records.push((position, record))
		});
		assert_eq!(records, fourth.records());
		assert_eq!(stored.staged().record(1), third.record(1));
		assert_eq!((stored.record(1), fourth.record(1)), (None, None));
		drop(stored);
		// What is in tables of no state is taken out, some at a time:
		// and nothing of the state, or of what is coming.
		let before = |store: &mut Store| {
			let txn = store.begin();
			let all = [
				"outputs.1",
				"tree.1",
				"outputs.2",
				"tree.2",
				"outputs.4",
				"tree.4",
			];
			let left: usize = all.iter().map(|name| rows(&txn, name)).sum();
			let kept = ["outputs.3", "tree.3", "outputs.5", "tree.5"];
			let kept: Vec<usize> = kept.iter().map(|name| rows(&txn, name)).collect();
			(left, kept)
		};
		let (all, kept) = before(&mut store);
		assert!(all > 2 * 42 && kept[0] == 4 && kept[2] == 3);
		assert!(sweep(&mut store, 10).unwrap());
		assert_eq!(before(&mut store), (all - 10, kept.clone()));
		assert!(sweep(&mut store, all - 10).unwrap());
		assert_eq!(before(&mut store), (0, kept.clone()));
		assert!(!sweep(&mut store, 10).unwrap());
		assert_eq!(before(&mut store), (0, kept));
		// And the store is read as it was left.
		let read = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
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
		let (mut store, dir) = store("chain_named");
		let owner = key().public();
		let alice = Record {
			name: Name::new("alice").unwrap(),
			owner: owner.hash(),
			value: [3; 32],
			memo: [4; 32],
		};
		let later = Record {
			owner: [9; 32],
			..alice
		};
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
			vec![Op::Reveal {
				record: alice,
				salt,
				position: 1,
			}],
			vec![Op::Update {
				record: later,
				key: owner,
				signature: key().sign(0, &later.to_sign()),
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
			assert_eq!(chain.names().root() == none, at == 0);
			blocks.push(block);
		}
		assert_eq!(chain.names().record(&alice.name), Some(later));
		assert_eq!(
			(chain.outputs().record(1), chain.outputs().next()),
			(None, 4)
		);
		// What became of the state, a block at a time: the names that
		// are other than they were, each hash of their tree on the way
		// up, and what the names had before, to take the block back.
		let changes = chain.changes();
		let place = alice.name.place();
		assert_eq!(changes.len(), 3);
		assert!(changes[0].named.is_empty() && changes[0].naming.is_empty());
		assert_eq!(changes[1].named, [(place, Some(alice))]);
		assert_eq!(changes[2].named, [(place, Some(later))]);
		assert_eq!(changes[1].naming.len(), 129);
		assert_eq!(changes[2].naming[0], ((0, place), Some(later.hash())));
		assert_eq!(
			changes[2].naming[128],
			((128, 0), Some(chain.names().root()))
		);
		let had = |change: &super::Change| change.undo.as_ref().map(|undo| undo.2.clone());
		assert_eq!(had(&changes[0]), Some(Vec::new()));
		assert_eq!(had(&changes[1]), Some(vec![(place, None)]));
		assert_eq!(had(&changes[2]), Some(vec![(place, Some(alice))]));
		// The reveal's commitment is among what the block spent.
		assert_eq!(changes[1].undo.as_ref().unwrap().0.len(), 1);

		// Kept, the chain is over the store, with no name in mind: and
		// one that is read from the store has them.
		let commitments = |store: &Store| {
			let (stored, mut all) = (Stored::of(store), Vec::new());
			stored.commitments(&mut |position, made| {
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
		// Which outputs are commitments to names is kept with them:
		// the one that the first block made, until it was revealed.
		save_state(&mut txn, &changes[0]).unwrap();
		txn.commit().unwrap();
		assert_eq!(commitments(&store), [(1, 1)]);
		let mut txn = store.begin();
		for change in &changes[1..] {
			save_state(&mut txn, change).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(commitments(&store), []);
		let stored = Stored::of(&store);
		assert!(chain.in_mind().0 > 129);
		chain.rebase((stored.clone(), stored.clone()), stored.clone(), 3);
		assert_eq!(chain.in_mind(), (0, 0));
		assert_eq!(chain.names().record(&alice.name), Some(later));
		assert_eq!(chain.names().beside(place).len(), 128);
		// They are read from the store in the order of their places.
		assert_eq!(chain.names().range(0, u128::MAX), [(place, later)]);
		assert_eq!(chain.names().range(0, place - 1), []);
		assert_eq!(chain.names().range(place + 1, u128::MAX), []);
		drop(stored);
		// Names that come piece by piece are kept beside those, and
		// are read as names are: the state that the store has is as
		// it was.
		let mut coming = Names::new();
		let bob = Record {
			name: Name::new("bob").unwrap(),
			..alice
		};
		coming.put(alice);
		coming.put(bob);
		let all = coming.range(0, u128::MAX);
		let whole = ((128, 0), coming.root());
		let top = Piece {
			naming: named_top(&[whole]).1,
			..Piece::default()
		};
		let output = |amount: u64| crate::outputs::Record {
			commitment: [1; 32],
			memo: [0; 20],
			amount,
			made: 3,
		};
		let piece = Piece {
			records: vec![(7, output(0)), (8, output(5))],
			naming: named_nodes(whole.0, &all).1,
			named: all.clone(),
			..Piece::default()
		};
		for piece in [&top, &piece] {
			let mut txn = store.begin();
			save_piece(&mut txn, piece).unwrap();
			txn.commit().unwrap();
		}
		let stored = Stored::of(&store);
		let over = Names::over(stored.staged());
		assert_eq!((over.root(), over.in_mind()), (coming.root(), 0));
		assert_eq!(over.range(0, u128::MAX), all);
		for (place, record) in &all {
			assert_eq!(over.record(&record.name), Some(*record));
			assert_eq!(over.beside(*place), coming.beside(*place));
		}
		assert_eq!(Names::over(stored.clone()).root(), chain.names().root());
		// And of the outputs that came, which are commitments.
		let mut coming = Vec::new();
		stored.staged().commitments(&mut |position, made| {
			coming.push((position, made));
			true
		});
		assert_eq!((coming, commitments(&store)), (vec![(7, 3)], Vec::new()));
		drop((over, stored));
		let mut txn = store.begin();
		unstage(&mut txn).unwrap();
		txn.commit().unwrap();
		let read = load(&store, network(), None, UNDO).unwrap();
		assert_eq!((read.state, read.bad.len()), (Some(3), 0));
		let mut read = read.chain;
		assert_eq!(read.names().root(), chain.names().root());
		assert_eq!(read.names().record(&alice.name), Some(later));
		assert_eq!(read.in_mind().0, 0);
		// The body, as it was kept: with the record that it put.
		let body = read.body(&blocks[2].header.id()).unwrap();
		assert_eq!(body, Body::of(&blocks[2].body));
		assert_eq!(body.named.len(), 1);

		// A branch of more work, which parts after the first block and
		// has nothing of the name: the chain goes over to it, and the
		// name is not registered. Its commitment is there again.
		let mut other = Chain::new(network());
		assert_eq!(taken(&mut other, &blocks[0]), Ok(true));
		let mut branch = Vec::new();
		for tag in 20..23 {
			let block = mined(&other, vec![reward(given, tag)]);
			assert_eq!(taken(&mut other, &block), Ok(true));
			branch.push(block);
		}
		for (at, block) in branch.iter().enumerate() {
			assert_eq!(taken(&mut read, block), Ok(at == 2));
		}
		assert_eq!(read.best(), other.best());
		assert_eq!(
			(read.names().root(), read.names().record(&alice.name)),
			(none, None)
		);
		assert_eq!(read.outputs().root(), other.outputs().root());
		assert!(read.outputs().record(1).is_some());
		// Kept so: two blocks taken back and three applied, each a
		// change, the names with them.
		let changes = read.changes();
		assert_eq!(changes.len(), 5);
		assert_eq!(changes[0].named, [(place, Some(alice))]);
		assert_eq!(changes[1].named, [(place, None)]);
		assert!(changes[2..].iter().all(|change| change.named.is_empty()));
		let mut txn = store.begin();
		for block in &branch {
			save_header(&mut txn, &block.header).unwrap();
			save_body(&mut txn, &block.header.id(), &Body::of(&block.body)).unwrap();
		}
		for change in &changes {
			save_state(&mut txn, change).unwrap();
		}
		txn.commit().unwrap();
		assert_eq!(commitments(&store), [(1, 1)]);
		drop(read);
		let mut again = load(&store, network(), None, UNDO).unwrap().chain;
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
			key: owner,
			signature: key().sign(0, &later.to_sign()),
		};
		let mut wrong = mined(&again, vec![with(vec![update], 31)]);
		wrong.header.state = state_of(&again.outputs().root(), &none);
		assert!(again.mine(&mut wrong.header, 0, 10_000));
		assert_eq!(taken(&mut again, &wrong), Err(Invalid::State));
		assert_eq!(again.names().record(&alice.name), Some(alice));
		let _ = fs::remove_dir_all(&dir);
	}

	/// Puts in `store` the headers of `blocks`, what `chain` has of
	/// their blocks, and what became of its state since this was last
	/// done: and gives the store as it then is, with the number of the
	/// last change that it has, which `seq` is left as.
	fn kept(store: &mut Store, chain: &mut Chain, blocks: &[&Block], seq: &mut u64) -> Arc<Stored> {
		let mut txn = store.begin();
		for block in blocks {
			let id = block.header.id();
			save_header(&mut txn, &block.header).unwrap();
			if let Some(bytes) = chain.block(&id) {
				super::save_encoded(&mut txn, &id, &bytes).unwrap();
			}
		}
		for change in chain.changes() {
			save_state(&mut txn, &change).unwrap();
			*seq = change.seq;
		}
		txn.commit().unwrap();
		Stored::of(store)
	}

	#[test]
	fn chain_over() {
		// A chain over a store has in mind what the store has not yet,
		// and no more: the outputs, the hashes of their tree and the
		// blocks are read from the store when they are wanted.
		let given = 1500 * COIN;
		let (mut store, dir) = store("chain_over");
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
		let stored = kept(&mut store, &mut ours, &all, &mut seq);
		assert_eq!(seq, 4);
		ours.rebase((stored.clone(), stored.clone()), stored.clone(), seq);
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
		ours.rebase((stored.clone(), stored.clone()), stored.clone(), seq);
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
		let stored = kept(&mut store, &mut ours, &all, &mut seq);
		ours.rebase((stored.clone(), stored.clone()), stored.clone(), seq);
		assert_eq!(ours.in_mind(), (0, 0));
		same(&ours, &rivals);
		let fifth_id = fifth.header.id();
		assert_eq!(ours.block(&fifth_id), whole.block(&fifth_id));
		// And a chain that is read from that store is the same, with
		// nothing in mind.
		let loaded = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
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
		late.rebase((stored.clone(), stored.clone()), before, 0);
		assert_eq!(late.outputs().root(), root);
		assert!(late.in_mind().0 > 42);
		for position in 0..rivals.outputs().next() + 1 {
			assert_eq!(
				late.outputs().record(position),
				rivals.outputs().record(position)
			);
		}
		// Kept, in a store of its own: and then it is over that.
		let (mut other, other_dir) = self::store("chain_over_late");
		let mut seq = 0;
		let stored = kept(&mut other, &mut late, &[], &mut seq);
		assert!(seq > 0);
		late.rebase((stored.clone(), stored.clone()), stored, seq);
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
		assert_eq!(chain.unworked(&headers, false), headers);
		assert_eq!(chain.unworked(&headers[1..], false), []);
		assert_eq!(
			chain.unworked(&[headers[0], headers[2]], false),
			[headers[0]]
		);
		chain.take_header(&headers[0], headers[0].time).unwrap();
		assert_eq!(chain.unworked(&headers, false), headers[1..]);
		// And not one whose claim does not meet its target: which is
		// seen without the work.
		let mut unmet = headers[1];
		unmet.mix = [0xff; 32];
		let other = chain.unworked(&[unmet], false);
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
		assert_eq!(chain.unworked(&headers[2..], false), []);
		assert_eq!(chain.unworked(&headers[2..], true), headers[2..]);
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
		let (mut store, dir) = store("chain_ahead");
		let mut seq = 0;
		let all: Vec<&Block> = blocks[..3].iter().collect();
		let stored = kept(&mut store, &mut ours, &all, &mut seq);
		plain.changes();
		let fourth = &blocks[3];
		let made = ours
			.tip()
			.ahead(&fourth.header, &Body::of(&fourth.body))
			.unwrap();
		for chain in [&mut ours, &mut plain] {
			chain.rebase((stored.clone(), stored.clone()), stored.clone(), seq);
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
		// Given: had, and waiting. The chain is where it was, and
		// the block is not to be had of it by others.
		assert_eq!(give(&mut chain, &blocks[1], proof(&blocks[1])), Ok(false));
		assert!(chain.has(&ids[1]) && chain.awaits(&ids[1]) && !chain.awaits(&ids[0]));
		assert_eq!(chain.height(), 1);
		assert!(chain.held(&ids[1]).is_none() && chain.held(&ids[0]).is_some());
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
		assert_eq!(
			chain.verified(&ids[3], &[9; 32], false),
			Err(Invalid::Proof)
		);
		assert!(!chain.has(&ids[3]) && !chain.awaits(&ids[3]));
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
}
