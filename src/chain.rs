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
use crate::reach::Reach;
use crate::store::{Store, Txn};
use crate::target::{Schedule, Target, Work};
use crate::tree::{HEIGHT_MOST, Tree};
use crate::work::{self, Params};
use std::collections::{HashMap, HashSet};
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
/// outputs after it are `outputs`: which the header is to state
/// ([`crate::reach`]).
pub fn reached(header: &Header, outputs: &Outputs) -> Reach {
	Reach {
		height: header.height,
		next: outputs.next(),
		outputs: outputs.root(),
		tip: header.before,
	}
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
	/// One whose header states another reach of the chain than the
	/// chain has with it.
	Statement,
	/// One that a rule of what a block may do refuses.
	Refused(Refused),
	/// A block whose proof is none, or is not a proof of it.
	Proof,
	/// Bytes that are no block.
	Malformed,
	/// A chain that is asked to begin from a block that it may not
	/// begin from, having blocks ([`Chain::begins_at`]).
	Begun,
}

/// A header that was taken.
struct Known {
	header: Header,
	/// The work of its chain, from the beginning to it.
	sum: Work,
	/// Its block's transactions, if they are had: which are held to
	/// the rules when the block is applied, and not before.
	body: Option<Vec<Transaction>>,
	/// The block's proof, as it came with them: and whether it was
	/// checked, which it is once and not again.
	proof: Vec<u8>,
	checked: bool,
}

/// Whoever makes the proofs of blocks, and checks them: each for the
/// block of `body` at the height `height`, after the header `before`,
/// when the outputs before it are `outputs`. A proof is bytes to the
/// chain, and what they are is for this to say ([`crate::proven`]).
pub trait Proofs: Send + Sync {
	/// The proof of the block of `body` after the header `before`:
	/// none, if the block is one that has none. `was` is the proof
	/// that the block of `before` has, if it has one: as a proof of a
	/// chain is made from the proof of the chain before.
	fn make(
		&self,
		outputs: &Outputs,
		before: &Header,
		body: &[Transaction],
		was: Option<&[u8]>,
	) -> Option<Vec<u8>>;
	/// Makes ready what proofs are made and checked by, if that takes
	/// a while and is not yet done: so that the first proof does not
	/// wait for it.
	fn ready(&self) {}
	/// Whether `proof` is one, of the block of the header `header`.
	fn check(
		&self,
		outputs: &Outputs,
		before: &Header,
		header: &Header,
		body: &[Transaction],
		proof: &[u8],
	) -> bool;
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
	/// The root of the names: of which there are none yet.
	names: Digest,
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
	/// The headers whose transactions were forgotten, for not holding,
	/// since that was last asked.
	forgotten: Vec<Digest>,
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
			nonce: [0; 32],
		};
		// Its mix is what its work comes to, with the nonce that is
		// nothing: so that the proof of the block after it shows the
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
			body: Some(Vec::new()),
			proof: Vec::new(),
			checked: true,
		};
		Self {
			network,
			names: Tree::new(HEIGHT_MOST, Domain::Names).root(),
			known: HashMap::from([(began, first)]),
			after: HashMap::new(),
			below: vec![began],
			applied: Vec::new(),
			undo: UNDO,
			begun: 0,
			outputs: Outputs::new(),
			forgotten: Vec::new(),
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

	/// The proof of the block of the header `id`, as it came with the
	/// block: if the block is had, and has one.
	pub fn proof(&self, id: &Digest) -> Option<&[u8]> {
		let known = self.known.get(id)?;
		known
			.body
			.as_ref()
			.map(|_| &known.proof[..])
			.filter(|proof| !proof.is_empty())
	}

	/// The block of the header `id` as it is sent and kept, if its
	/// transactions are had: with its proof ([`body::pack`]).
	pub fn block(&self, id: &Digest) -> Option<Vec<u8>> {
		let known = self.known.get(id)?;
		Some(body::pack(known.body.as_ref()?, &known.proof))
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

	/// The outputs as they were after the block of the header `id`,
	/// the same way: if that block is of the chain that is kept to,
	/// and is not below the base. They are the outputs as they are,
	/// with each block after that one taken back.
	pub fn snapshot_at(&self, id: &Digest) -> Option<Vec<u8>> {
		let height = self.known.get(id)?.header.height;
		let above = height.checked_sub(self.base())? as usize;
		if self.at(height) != Some(*id) {
			return None;
		}
		let mut outputs = self.outputs.clone();
		for applied in self.applied[above..].iter().rev() {
			outputs.undo(&applied.taken, applied.next);
		}
		Some(outputs.to_bytes())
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
		let known = self.known.get(id).ok_or(Invalid::NoHeader)?;
		if !self.begins_at(id) {
			return Err(Invalid::Begun);
		}
		let (header, proofs) = (&known.header, self.proofs.as_ref().ok_or(Invalid::Proof)?);
		let (body, before) = (known.body.as_ref(), self.known.get(&header.before));
		let (Some(body), Some(before)) = (body, before) else {
			return Err(Invalid::Proof);
		};
		let held = match self.trusting {
			true => !known.proof.is_empty(),
			false => proofs.check(&outputs, &before.header, header, body, &known.proof),
		};
		if !held {
			return Err(Invalid::Proof);
		}
		if reached(header, &outputs).hash() != header.statement {
			return Err(Invalid::Statement);
		}
		if state_of(&outputs.root(), &self.names) != header.state {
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
		self.begun = self.known[id].header.height;
		(self.below, self.outputs) = (below, outputs);
		self.applied.clear();
		Ok(())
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
			proof: Vec::new(),
			checked: false,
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
		// Its proof, if blocks are to have one: which is checked once,
		// against the outputs as they are before it.
		if let (Some(proofs), false) = (&self.proofs, known.checked) {
			let before = &self.known[&header.before].header;
			let held = match self.trusting {
				true => !known.proof.is_empty(),
				false => proofs.check(&self.outputs, before, header, body, &known.proof),
			};
			if !held {
				return Err(Invalid::Proof);
			}
		}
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
			(
				reached(header, &self.outputs).hash(),
				header.statement,
				Invalid::Statement,
			),
		];
		for (is, to_be, invalid) in said {
			if is != to_be {
				self.outputs.undo(&taken, next);
				return Err(invalid);
			}
		}
		self.known
			.get_mut(id)
			.expect("a header that is known")
			.checked = true;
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
		body: Vec<Transaction>,
		proof: Vec<u8>,
	) -> Result<bool, Invalid> {
		let known = self.known.get_mut(id).ok_or(Invalid::NoHeader)?;
		if known.body.is_some() {
			return Ok(false);
		}
		(known.body, known.proof) = (Some(body), proof);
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
				(known.body, known.proof) = (None, Vec::new());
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
		let mut header = header;
		header.statement = reached(&header, &outputs).hash();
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
/// header `id`, with no proof.
pub fn save_body(txn: &mut Txn, id: &Digest, body: &[Transaction]) -> Result<(), Error> {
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
	Ok(())
}

/// How many blocks can be taken back, unless a chain is told another
/// number ([`Chain::keep_undo`]): a week of them.
pub const UNDO: usize = 1008;

/// What the store has the base under: the block that a node began
/// from, and the outputs after it.
const CHAIN_TABLE: &str = "chain";
const BASE_KEY: &[u8] = b"base";

/// Puts in the store that the node began from the block of the header
/// `id`, with the outputs after it as `outputs` are
/// ([`Outputs::to_bytes`]).
pub fn save_base(txn: &mut Txn, id: &Digest, outputs: &[u8]) -> Result<(), Error> {
	txn.put(CHAIN_TABLE, BASE_KEY, &[&id[..], outputs].concat())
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
	let bodies = store.table(BODIES_TABLE)?;
	let mut bad = Vec::new();
	// The block that the node began from, if it began from a proof:
	// with the outputs after it, as they were kept.
	if let Some(base) = store.table(CHAIN_TABLE)?.get(BASE_KEY)? {
		let split = base.split_at_checked(32);
		let begun = split.and_then(|(id, outputs)| {
			let id: Digest = id.try_into().ok()?;
			let block = bodies.get(&id).ok().flatten()?;
			chain.take_packed(&id, &block).ok()?;
			chain.begin_at(&id, Outputs::from_bytes(outputs)?).ok()
		});
		if begun.is_none() {
			strays += 1;
		}
	}
	// The lowest first: so that a block is applied after the block
	// before it, and one that does not hold is found not to by itself.
	// A block that is taken before the one that it goes on from waits,
	// and is applied with it: and if it then does not hold, the other
	// is taken back with it, and would be told of as bad too.
	let height = |id: &Digest| chain.header(id).map_or(0, |header| header.height);
	let mut by_height = taken.clone();
	by_height.sort_by_key(|id| (height(id), *id));
	for id in &by_height {
		let Some(bytes) = bodies.get(id)? else {
			continue;
		};
		if chain.take_packed(id, &bytes).is_err() {
			bad.push(*id);
		}
	}
	// A block that waited and then did not hold is among the bad too.
	bad.extend(chain.forgotten());
	bad.sort();
	bad.dedup();
	chain.trusting = false;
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
pub(crate) mod test {
	use crate::body;
	use crate::chain::Proofs;
	use crate::chain::{
		AHEAD, Block, COIN, Chain, Invalid, Network, UNDO, body_of, forget_body, load, save_base,
		save_body, save_header, state_of, subsidy,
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
	use std::sync::atomic::{AtomicUsize, Ordering};
	use std::sync::{Arc, Mutex, OnceLock};

	const BEGAN: u64 = 1_000_000;

	/// Proofs for the tests, which are quick: a block's is a hash of
	/// what it is a proof of, and whoever checks one counts that it
	/// did. One that takes none finds no proof to be one.
	pub(crate) struct Stamped {
		pub(crate) checks: AtomicUsize,
		pub(crate) takes: bool,
		/// Each proof that was made: of a block of which height, and
		/// with which proof of the block before.
		pub(crate) made: Mutex<Vec<(u32, Option<Vec<u8>>)>>,
	}

	impl Stamped {
		pub(crate) fn new(takes: bool) -> Arc<Self> {
			Arc::new(Self {
				checks: AtomicUsize::new(0),
				takes,
				made: Mutex::new(Vec::new()),
			})
		}

		fn stamp(before: &Header, height: u32, body: &[Transaction]) -> Vec<u8> {
			let of = [&before.id()[..], &height.to_le_bytes(), &body::encode(body)].concat();
			crate::blake3::hash(&of).to_vec()
		}
	}

	impl Proofs for Stamped {
		fn make(
			&self,
			_: &Outputs,
			before: &Header,
			body: &[Transaction],
			was: Option<&[u8]>,
		) -> Option<Vec<u8>> {
			let made = (before.height + 1, was.map(<[u8]>::to_vec));
			self.made.lock().unwrap().push(made);
			Some(Self::stamp(before, before.height + 1, body))
		}

		fn check(
			&self,
			_: &Outputs,
			before: &Header,
			header: &Header,
			body: &[Transaction],
			proof: &[u8],
		) -> bool {
			self.checks.fetch_add(1, Ordering::Relaxed);
			self.takes && proof == Self::stamp(before, header.height, body)
		}
	}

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
		// Or another reach of the chain than the chain has with it.
		let mut other = chain
			.build(vec![reward(given, 3)], due(3), [0; 32])
			.unwrap();
		assert_eq!(
			other.header.statement,
			super::reached(&other.header, &{
				let mut after = chain.outputs().clone();
				after.apply(3, given, [0; 32], &other.body).unwrap();
				after
			})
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
		// Transactions that are none, and some that are not the
		// block's: and with the fourth block's not its own, the chain
		// is as far as the third.
		txn.put(super::BODIES_TABLE, &other[0].header.id(), b"not a block")
			.unwrap();
		save_body(&mut txn, &blocks[3].header.id(), &[reward(given, 5)]).unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, network(), None, UNDO).unwrap();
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
				.make(chain.outputs(), before, &block.body, None)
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
		assert_eq!(packed, body::pack(&own.body, &proof));
		assert_eq!(ours.proof(&id), Some(&proof[..]));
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
		save_body(&mut txn, &second_id, &second.body).unwrap();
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
				.make(theirs.outputs(), &before, &block.body, None)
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
		save_base(&mut txn, &fourth, &snapshots[3]).unwrap();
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
		// A base that is none is passed over: and the blocks after it
		// then have nothing to go on from.
		let mut txn = store.begin();
		save_base(&mut txn, &fourth, b"no outputs").unwrap();
		txn.commit().unwrap();
		let loaded = load(&store, network(), Some(stamped.clone()), UNDO).unwrap();
		assert_eq!((loaded.chain.height(), loaded.strays), (0, 1));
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
