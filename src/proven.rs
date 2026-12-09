//! A block's proof, whole: the tables of every type that a block is
//! proven of, in one proof, and what holds that proof to the block.
//!
//! # What is proven
//!
//! The payments of the block ([`crate::payments`]): the signatures of
//! its inputs, if it has any; its items, in their order; and what is
//! done to the tree of outputs. And the work of the header before the
//! block's ([`crate::block`]). One table hashes for all of them.
//!
//! # What holds it to a block
//!
//! The proof states hashes: of the registers that the logic begins
//! from and ends with, of what is kept of the tree before and after,
//! and the id of a header that was worked. Whoever checks it has the
//! block and the outputs as they were before it, and so has what
//! those are to be:
//!
//! - the logic begins as a block of that height does, with what such
//!   a block is given, at the next position, and from the set of what
//!   is signed that the proof states: or from the set with nothing in
//!   it, if the proof has no signatures;
//! - it ends as the block, applied outside any proof, ends: which is
//!   with nothing in hand, having made what it spent and was given;
//! - the tree begins at the root that the outputs have, and ends
//!   where the block leaves it, with the same things done to it that
//!   the logic asked;
//! - and the header that was worked is the header before the block's,
//!   with the pairs of its height.
//!
//! So a node that checks a block in this way applies it as it is
//! outside a proof, and finds the proof to say the same. That is no
//! saving yet: it is what shows the proof to be of the block, before
//! there is a proof of a proof to take the block's place.
//!
//! # Beside the search for a nonce
//!
//! Nothing here is of the block's own header but its height: the
//! proof is made while the nonce is searched for, and is of whatever
//! header that search ends with.

use crate::argument::{self, Part, Proof, Stated, Timed, Zero, commit_programs_of};
use crate::block;
use crate::chain::subsidy;
use crate::circuit::Circuit;
use crate::commit::{Opening, Params as Commitment};
use crate::field::F;
use crate::hash::{Digest, Domain};
use crate::header::Header;
use crate::items::SIGNED;
use crate::logic::{Refused, Registers};
use crate::names::Names;
use crate::outputs::{Kept, Outputs};
use crate::payment::Transaction;
use crate::payments::{self, Filled, public};
use crate::product::{self, Level};
use crate::transcript::Transcript;
use crate::tree::Tree;
use crate::work::Params;

/// What the transcript of a block's proof begins from.
const LABEL: &[u8] = b"tabminer: a block";

/// The level that the proofs of a chain's blocks are held to: how
/// unlikely a false one is to be taken, as a power of two.
pub const LEVEL: u32 = 124;

/// The most rows that a table of a block's proof may be said to have,
/// as a power of two.
const MOST_ROWS: u8 = 26;

/// The circuits of every table of a block's proof.
pub struct Circuits {
	pub payments: payments::Circuits,
	pub block: block::Circuits,
	/// What the work goes by.
	pub work: Params,
}

impl Circuits {
	/// The circuits, for work of the kind that `work` says.
	pub fn new(work: &Params) -> Self {
		Self {
			payments: payments::Circuits::new(),
			block: block::Circuits::new(work),
			work: *work,
		}
	}

	/// The circuits of a proof's tables, in their order: with those of
	/// the signatures first, if `signed` is set.
	fn order(&self, signed: bool) -> Vec<&Circuit> {
		let (of, block) = (&self.payments, &self.block);
		let signatures = [&of.chains, &of.signed];
		let own = [
			&of.head,
			&of.input,
			&of.output,
			&of.ends[0],
			&of.done,
			&of.ends[1],
		];
		let work = [
			&block.text,
			&block.text,
			&block.items,
			&block.steps,
			&block.mixing,
			&block.worked.circuit,
		];
		let mut order: Vec<&Circuit> = signatures.into_iter().filter(|_| signed).collect();
		order.extend(own.map(|item| &item.circuit));
		order.extend([&of.climbs, &of.changes]);
		order.extend(work);
		order.push(&of.compressions);
		order
	}
}

/// A block's proof, as it goes with the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockProof {
	/// The root of the set of what is signed, if the block spends
	/// anything.
	pub signed: Option<Digest>,
	/// How many rows each table has, as a power of two, in the order
	/// of the tables.
	pub rows: Vec<u8>,
	pub proof: Proof,
}

/// The root of the set of what is signed that has nothing in it.
fn unsigned() -> Digest {
	Tree::new(SIGNED, Domain::Signed).root()
}

/// Proves the block of `transactions` at the height `height`, after
/// the header `before`, when the outputs before it are `outputs`. The
/// commitment is made as `template` says. A block that is refused is
/// not proven. How long each part took is put in `timed`.
pub fn prove(
	circuits: &Circuits,
	template: &Commitment,
	outputs: &Outputs,
	before: &Header,
	height: u32,
	transactions: &[Transaction],
	timed: &mut Vec<Timed>,
) -> Result<BlockProof, Refused> {
	let began = std::time::Instant::now();
	let mut after = outputs.clone();
	let payments = payments::Block::gather(&mut after, height, subsidy(height), transactions)?;
	let work = block::Block::gather(&circuits.work, before);
	let mut asked = payments.asked();
	asked.append(&work.work.asked);
	let mut tables = payments.own(&circuits.payments);
	tables.extend(work.own(&circuits.block));
	let hashes = asked.rows(&circuits.payments.compressions);
	tables.push(Filled::new(&circuits.payments.compressions, hashes));
	timed.push(("the rows of the tables", began.elapsed()));
	let began = std::time::Instant::now();
	let made: Vec<_> = tables.iter().map(Filled::table).collect();
	let stated: Vec<Stated> = made.iter().map(Stated::of).collect();
	let programs = commit_programs_of(
		template,
		&stated,
		&[&circuits.block.program[..], &circuits.block.cache[..]],
	);
	timed.push(("the commitment to the text", began.elapsed()));
	let mut transcript = Transcript::new(LABEL);
	let proof = argument::prove_timed(template, &made, Some(&programs), &mut transcript, timed);
	Ok(BlockProof {
		signed: payments.said().signed,
		rows: stated.iter().map(|stated| stated.rows as u8).collect(),
		proof,
	})
}

/// What each table of the proof `proven` is to state, in the order of
/// the tables, if it is of the block of `transactions` at the height
/// `height`, after the header `before`, when the outputs before it
/// are `outputs`: nothing, for a table that states nothing. There is
/// none of it if the block is refused.
fn stated(
	circuits: &Circuits,
	proven: &BlockProof,
	outputs: &Outputs,
	before: &Header,
	height: u32,
	transactions: &[Transaction],
) -> Option<Vec<Vec<u32>>> {
	// The block as it is outside a proof, from the set that the proof
	// states: or from the set with nothing in it.
	let given = subsidy(height);
	let signed = proven.signed.unwrap_or_else(unsigned);
	let first = Registers::begin(height, outputs.next(), given, signed).ok()?;
	let kept = Kept::begin(outputs.root());
	let applied = outputs
		.clone()
		.apply(height, given, signed, transactions)
		.ok()?;
	let said = payments::Said {
		signed: proven.signed,
		logic: [first.hash(), applied.logic.hash()],
		outputs: [kept.hash(), applied.kept.hash()],
	};
	let ends = payments::Ends {
		logic: [first, applied.logic],
		kept: [kept, applied.kept],
		named: [applied.named; 2],
	};
	payments::held(&said, &ends).ok()?;
	let work = block::Said {
		id: before.id(),
		mask: circuits.work.mask_at(before.height),
	};
	// Each at the place of the table that states it.
	let signatures = usize::from(proven.signed.is_some()) * 2;
	let mut stated = vec![Vec::new(); circuits.order(proven.signed.is_some()).len()];
	if let Some(root) = &proven.signed {
		stated[1] = public(&[*root]);
	}
	stated[signatures + 3] = public(&said.logic);
	stated[signatures + 5] = public(&said.outputs);
	stated[signatures + 13] = work.public();
	Some(stated)
}

/// Whether the tables of `proven` are of sizes that the tables of a
/// block's proof have: as many as there are, none of more rows than
/// any has, those of the work as the work has them, and the table that
/// hashes of no fewer rows than the work asks of it.
fn shaped(circuits: &Circuits, proven: &BlockProof) -> bool {
	let count = circuits.order(proven.signed.is_some()).len();
	if proven.rows.len() != count || proven.rows.iter().any(|rows| *rows > MOST_ROWS) {
		return false;
	}
	let log = |count: u32| count.next_power_of_two().trailing_zeros() as u8;
	let work = &circuits.work;
	let steps = 2 * work.reads * work.steps;
	let known = [
		crate::work::WINDOWS.trailing_zeros() as u8,
		work.log_cache as u8,
		log(2 * work.reads),
		log(steps),
		log(work.reads),
		0,
	];
	// An item asks for three hashes: and the row that states the
	// header for five.
	let last = count - 1;
	proven.rows[last - 6..last] == known && proven.rows[last] >= log(6 * work.reads + 5)
}

/// Whether `proven` is a proof of the block of `transactions` at the
/// height `height`, after the header `before`, when the outputs before
/// it are `outputs`. Nothing that a proof holds can make this fail
/// otherwise than by saying no.
pub fn verify(
	circuits: &Circuits,
	template: &Commitment,
	outputs: &Outputs,
	before: &Header,
	height: u32,
	transactions: &[Transaction],
	proven: &BlockProof,
) -> bool {
	let order = circuits.order(proven.signed.is_some());
	let Some(public) = stated(circuits, proven, outputs, before, height, transactions) else {
		return false;
	};
	if !shaped(circuits, proven) {
		return false;
	}
	let last = order.len() - 1;
	let tables = order.iter().zip(&public).zip(&proven.rows);
	let stated: Vec<Stated> = tables
		.map(|((circuit, public), rows)| Stated {
			circuit,
			rows: usize::from(*rows),
			public,
		})
		.collect();
	// Neither the text nor the cache is more than the tables that
	// are proven with it, for work of the chain's kind: for other
	// work one may be, and there is then no such proof.
	let rows = |stated: &Stated| stated.rows + stated.circuit.log_cols;
	let program = |at: usize| order[at].program_cols.trailing_zeros() as usize + stated[at].rows;
	let programs = program(last - 6).max(program(last - 5));
	if stated.iter().map(rows).max() <= Some(programs) {
		return false;
	}
	let programs = commit_programs_of(
		template,
		&stated,
		&[&circuits.block.program[..], &circuits.block.cache[..]],
	)
	.root();
	let mut transcript = Transcript::new(LABEL);
	argument::verify(
		template,
		&stated,
		Some(&programs),
		&proven.proof,
		&mut transcript,
	)
}

/// Bytes that are being written.
#[derive(Default)]
struct Writing(Vec<u8>);

impl Writing {
	/// How many things follow.
	fn count(&mut self, count: usize) {
		self.0.extend((count as u32).to_le_bytes());
	}

	fn elements(&mut self, elements: &[F]) {
		self.count(elements.len());
		elements
			.iter()
			.for_each(|element| self.0.extend(element.to_bytes()));
	}

	fn pairs(&mut self, pairs: &[[F; 2]]) {
		self.count(pairs.len());
		pairs
			.iter()
			.flatten()
			.for_each(|element| self.0.extend(element.to_bytes()));
	}

	fn hashes(&mut self, hashes: &[Digest]) {
		self.count(hashes.len());
		hashes.iter().for_each(|hash| self.0.extend(hash));
	}

	fn numbers(&mut self, numbers: &[u64]) {
		self.count(numbers.len());
		numbers
			.iter()
			.for_each(|number| self.0.extend(number.to_le_bytes()));
	}

	/// Whether a thing is there, and the thing if it is.
	fn maybe<T>(&mut self, thing: &Option<T>, write: impl FnOnce(&mut Self, &T)) {
		self.0.push(u8::from(thing.is_some()));
		if let Some(thing) = thing {
			write(self, thing);
		}
	}

	fn zero(&mut self, zero: &Zero) {
		self.pairs(&zero.rounds);
		zero.ends
			.iter()
			.for_each(|end| self.0.extend(end.to_bytes()));
	}
}

/// Bytes that are being read, from the first on.
struct Reading<'a>(&'a [u8]);

impl Reading<'_> {
	fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
		let (taken, rest) = self.0.split_at_checked(N)?;
		self.0 = rest;
		taken.try_into().ok()
	}

	/// How many things follow, each of `each` bytes at the least: no
	/// more than there are bytes for.
	fn count(&mut self, each: usize) -> Option<usize> {
		let count = u32::from_le_bytes(self.take()?) as usize;
		(count.checked_mul(each)? <= self.0.len()).then_some(count)
	}

	fn element(&mut self) -> Option<F> {
		Some(F::from_bytes(&self.take()?))
	}

	fn elements(&mut self) -> Option<Vec<F>> {
		(0..self.count(16)?).map(|_| self.element()).collect()
	}

	fn pairs(&mut self) -> Option<Vec<[F; 2]>> {
		(0..self.count(32)?)
			.map(|_| Some([self.element()?, self.element()?]))
			.collect()
	}

	fn hashes(&mut self) -> Option<Vec<Digest>> {
		(0..self.count(32)?).map(|_| self.take()).collect()
	}

	fn numbers(&mut self) -> Option<Vec<u64>> {
		(0..self.count(8)?)
			.map(|_| Some(u64::from_le_bytes(self.take()?)))
			.collect()
	}

	fn maybe<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
		match self.take()? {
			[0] => Some(None),
			[1] => Some(Some(read(self)?)),
			_ => None,
		}
	}

	fn zero(&mut self) -> Option<Zero> {
		Some(Zero {
			rounds: self.pairs()?,
			ends: [self.element()?, self.element()?, self.element()?],
		})
	}
}

/// Writes `proof` after what `w` has: each thing after another, a
/// number its lowest byte first, and before each run of things how
/// many there are, in four bytes.
fn written(w: &mut Writing, proof: &Proof) {
	w.0.extend(proof.root);
	w.numbers(&proof.nonces);
	w.count(proof.parts.len());
	for part in &proof.parts {
		w.maybe(&part.constraints, Writing::zero);
		w.maybe(&part.muls, Writing::zero);
		w.maybe(&part.bus, |w, bus| {
			w.elements(&bus.products);
			w.count(bus.levels.len());
			for level in &bus.levels {
				w.pairs(&level.rounds);
				w.pairs(&level.ends);
			}
		});
		w.pairs(&part.row_rounds);
		w.elements(&part.row_ends);
		w.pairs(&part.bit_rounds);
		w.elements(&[part.bit_end]);
		w.pairs(&part.program_rounds);
		w.elements(&[part.program_end]);
		w.elements(&part.sums);
		w.elements(&part.program_sums);
	}
	w.pairs(&proof.point_rounds);
	w.elements(&proof.values);
	let opening = &proof.opening;
	w.elements(&opening.rounds);
	w.numbers(&opening.nonces);
	w.hashes(&opening.roots);
	w.elements(&opening.last);
	w.count(opening.leaves.len());
	opening.leaves.iter().for_each(|leaves| w.elements(leaves));
	w.count(opening.paths.len());
	opening.paths.iter().for_each(|path| w.hashes(path));
	w.elements(&opening.joined);
	w.hashes(&opening.joined_path);
}

/// The proof that `r` has next: none, if what is there is not one as
/// it is written.
fn read(r: &mut Reading) -> Option<Proof> {
	let (root, nonces) = (r.take()?, r.numbers()?);
	let one = |r: &mut Reading| -> Option<F> {
		match r.elements()?[..] {
			[one] => Some(one),
			_ => None,
		}
	};
	let part = |r: &mut Reading| -> Option<Part> {
		let (constraints, muls) = (r.maybe(Reading::zero)?, r.maybe(Reading::zero)?);
		let bus = r.maybe(|r| {
			let products = r.elements()?;
			let level = |r: &mut Reading| {
				Some(Level {
					rounds: r.pairs()?,
					ends: r.pairs()?,
				})
			};
			let levels = (0..r.count(8)?).map(|_| level(r)).collect::<Option<_>>()?;
			Some(product::Proof { products, levels })
		})?;
		Some(Part {
			constraints,
			muls,
			bus,
			row_rounds: r.pairs()?,
			row_ends: r.elements()?,
			bit_rounds: r.pairs()?,
			bit_end: one(r)?,
			program_rounds: r.pairs()?,
			program_end: one(r)?,
			sums: r.elements()?,
			program_sums: r.elements()?,
		})
	};
	let parts = (0..r.count(8)?).map(|_| part(r)).collect::<Option<_>>()?;
	let (point_rounds, values) = (r.pairs()?, r.elements()?);
	let opening = Opening {
		rounds: r.elements()?,
		nonces: r.numbers()?,
		roots: r.hashes()?,
		last: r.elements()?,
		leaves: (0..r.count(4)?)
			.map(|_| r.elements())
			.collect::<Option<_>>()?,
		paths: (0..r.count(4)?)
			.map(|_| r.hashes())
			.collect::<Option<_>>()?,
		joined: r.elements()?,
		joined_path: r.hashes()?,
	};
	Some(Proof {
		root,
		nonces,
		parts,
		point_rounds,
		values,
		opening,
	})
}

/// A proof as it is sent and kept ([`BlockProof::to_bytes`] has it
/// after what else a block's proof says).
pub fn to_bytes(proof: &Proof) -> Vec<u8> {
	let mut w = Writing::default();
	written(&mut w, proof);
	w.0
}

/// The proof that `bytes` are: none, if they are not one as it is
/// written, to the last byte.
pub fn from_bytes(bytes: &[u8]) -> Option<Proof> {
	let mut r = Reading(bytes);
	let proof = read(&mut r)?;
	r.0.is_empty().then_some(proof)
}

impl BlockProof {
	/// The proof as it is sent and kept: each thing after another, a
	/// number its lowest byte first, and before each run of things how
	/// many there are, in four bytes.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut w = Writing::default();
		w.maybe(&self.signed, |w, root| w.0.extend(root));
		w.count(self.rows.len());
		w.0.extend(&self.rows);
		written(&mut w, &self.proof);
		w.0
	}

	/// The proof that `bytes` are: none, if they are not one as it is
	/// written, to the last byte.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let mut r = Reading(bytes);
		let signed = r.maybe(|r| r.take())?;
		let rows = (0..r.count(1)?)
			.map(|_| r.take().map(|[rows]| rows))
			.collect::<Option<_>>()?;
		let proof = read(&mut r)?;
		r.0.is_empty().then_some(Self {
			signed,
			rows,
			proof,
		})
	}
}

/// Who makes the proofs of a chain's blocks and checks them, at the
/// level that the chain is held to.
pub struct Proving {
	circuits: Circuits,
	template: Commitment,
}

impl Proving {
	/// For a chain whose work is of the kind that `work` says.
	pub fn new(work: &Params) -> Self {
		Self {
			circuits: Circuits::new(work),
			template: Commitment::proven(0, 2, LEVEL),
		}
	}

	/// The proof of the block of `body` after the header `before`,
	/// when the outputs are `outputs`: none, if the block is refused.
	pub fn make(
		&self,
		outputs: &Outputs,
		_: &Names,
		before: &Header,
		body: &[Transaction],
		_: Option<&[u8]>,
	) -> Option<Vec<u8>> {
		let height = before.height.checked_add(1)?;
		let proven = prove(
			&self.circuits,
			&self.template,
			outputs,
			before,
			height,
			body,
			&mut Vec::new(),
		);
		proven.ok().map(|proven| proven.to_bytes())
	}

	/// Whether `proof` is one, of the block of the header `header`
	/// and of the transactions `body`. A proof of this kind is checked
	/// against the block's transactions, whole: which is why it is no
	/// chain's ([`crate::chain::Proofs`]), whose blocks do not have
	/// them ([`crate::body::Body`]).
	pub fn check(
		&self,
		outputs: &Outputs,
		before: &Header,
		header: &Header,
		body: &[Transaction],
		proof: &[u8],
	) -> bool {
		let proven = BlockProof::from_bytes(proof);
		proven.is_some_and(|proven| {
			verify(
				&self.circuits,
				&self.template,
				outputs,
				before,
				header.height,
				body,
				&proven,
			)
		})
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Part, Proof, Zero};
	use crate::chain::{Chain, Network, subsidy};
	use crate::circuit::{Table, balanced};
	use crate::commit::Opening;
	use crate::commit::Params as Commitment;
	use crate::field::F;
	use crate::header::Header;
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::payments::{self, Filled};
	use crate::product::{self, Level};
	use crate::proven::{
		BlockProof, Circuits, Proving, from_bytes, prove, shaped, stated, to_bytes, unsigned,
		verify,
	};
	use crate::signature::Secret;
	use crate::target::{Schedule, Target};
	use crate::work::Params;
	use crate::{block, items};
	use std::sync::OnceLock;

	/// Work that is quick.
	const SMALL: Params = Params {
		steps: 2,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};

	/// A network of work of the kind `work`.
	fn network(work: Params) -> Network {
		let first = Target::of_zeros(2);
		Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(first, Target::MOST),
			work,
		}
	}

	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// The transaction that takes what a block of the height `height`
	/// is given.
	fn reward(height: u32) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(subsidy(height), height as u8)],
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A transaction that spends the outputs at the positions
	/// `spent`, each of `amount`, and makes one of all of it.
	fn spending(spent: &[u64], amount: u64) -> Transaction {
		let public = key().public();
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
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A chain of `network` with two blocks, each of which takes what
	/// it is given: and its last header.
	fn chain(network: Network) -> (Chain, Header) {
		let mut chain = Chain::new(network);
		for height in 1..=2 {
			let time = network.began + 600 * u64::from(height);
			let mut block = chain.build(vec![reward(height)], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
		}
		let last = *chain.header(&chain.best()).unwrap();
		(chain, last)
	}

	/// The tables of a proof of the block of `transactions` after the
	/// last of a chain of two blocks, as [`prove`] makes them: with
	/// what the proof would say of them, but for the proof itself.
	fn gathered<'a>(
		circuits: &'a Circuits,
		transactions: &[Transaction],
	) -> (Vec<Filled<'a>>, BlockProof, Outputs, Header) {
		let (chain, last) = chain(network(circuits.work));
		let mut after = chain.outputs().clone();
		let payments = payments::Block::gather(&mut after, 3, subsidy(3), transactions).unwrap();
		let work = block::Block::gather(&circuits.work, &last);
		let mut asked = payments.asked();
		asked.append(&work.work.asked);
		let mut tables = payments.own(&circuits.payments);
		tables.extend(work.own(&circuits.block));
		tables.push(Filled::new(
			&circuits.payments.compressions,
			asked.rows(&circuits.payments.compressions),
		));
		let proven = BlockProof {
			signed: payments.said().signed,
			rows: tables
				.iter()
				.map(|table| table.stated().rows as u8)
				.collect(),
			proof: Default::default(),
		};
		(tables, proven, chain.outputs().clone(), last)
	}

	fn circuits() -> &'static Circuits {
		static MADE: OnceLock<Circuits> = OnceLock::new();
		MADE.get_or_init(|| Circuits::new(&SMALL))
	}

	#[test]
	fn proven_tables() {
		// The tables of a whole block's proof, of a block that spends
		// and of one that does not: they hold, what they send is what
		// they receive, they are the circuits that a checker has in
		// that order, and they state what a checker reckons from the
		// block.
		let circuits = circuits();
		let spends = vec![spending(&[0, 1], subsidy(1)), reward(3)];
		for (transactions, signed, count) in [(spends, true, 17), (vec![reward(3)], false, 15)] {
			let (tables, proven, outputs, last) = gathered(circuits, &transactions);
			assert_eq!((tables.len(), proven.signed.is_some()), (count, signed));
			let made: Vec<Table> = tables.iter().map(Filled::table).collect();
			assert!(made.iter().all(|table| table.broken().is_none()));
			assert!(balanced(&made));
			let order = circuits.order(signed);
			assert_eq!(order.len(), count);
			assert!(
				tables
					.iter()
					.zip(&order)
					.all(|(table, circuit)| std::ptr::eq(table.circuit, *circuit))
			);
			let public = stated(circuits, &proven, &outputs, &last, 3, &transactions).unwrap();
			let said: Vec<&Vec<u32>> = tables.iter().map(|table| &table.public).collect();
			assert_eq!(said, public.iter().collect::<Vec<_>>());
			assert_eq!(
				public.iter().filter(|public| !public.is_empty()).count(),
				3 + usize::from(signed)
			);
			// Of another block, of another height, after another
			// header, or from other outputs, it would state other
			// things: or the block would be refused.
			let other =
				|outputs: &Outputs, before: &Header, height: u32, transactions: &[Transaction]| {
					stated(circuits, &proven, outputs, before, height, transactions)
				};
			assert_ne!(
				other(&outputs, &Header { time: 5, ..last }, 3, &transactions),
				Some(public.clone())
			);
			assert_ne!(
				other(&outputs, &last, 4, &transactions),
				Some(public.clone())
			);
			assert_ne!(
				other(&Outputs::new(), &last, 3, &transactions),
				Some(public.clone())
			);
			let mut more = transactions.clone();
			more.last_mut().unwrap().outputs[0].memo[0] ^= 1;
			assert_ne!(other(&outputs, &last, 3, &more), Some(public.clone()));
			more.last_mut().unwrap().outputs[0].amount += 1;
			assert_eq!(other(&outputs, &last, 3, &more), None);
		}
	}

	#[test]
	fn proven_refused() {
		// What is no proof of the block, whatever it holds: seen
		// before any of it is checked.
		let circuits = circuits();
		let template = Commitment::proven(0, 2, 124);
		let transactions = vec![reward(3)];
		let (_, proven, outputs, last) = gathered(circuits, &transactions);
		assert!(shaped(circuits, &proven));
		let refused = |change: &dyn Fn(&mut BlockProof)| {
			let mut other = proven.clone();
			change(&mut other);
			let fits = shaped(circuits, &other);
			assert!(!verify(
				circuits,
				&template,
				&outputs,
				&last,
				3,
				&transactions,
				&other
			));
			!fits
		};
		// Tables of other numbers than a proof has, or of more rows
		// than any has.
		assert!(refused(&|proven| {
			proven.rows.pop();
		}));
		assert!(refused(&|proven| proven.rows.push(1)));
		assert!(refused(&|proven| proven.rows[0] = 27));
		assert!(!refused(&|proven| proven.rows[0] = 26));
		// The tables of the work, of other sizes than the work's: and
		// a table that hashes for less than the work asks.
		for table in 8..14 {
			assert!(refused(&|proven| proven.rows[table] += 1));
		}
		assert!(refused(&|proven| proven.rows[14] = 2));
		assert!(!refused(&|proven| proven.rows[14] = 20));
		// A proof that says it has signatures, with the tables of one
		// that has none.
		assert!(refused(&|proven| proven.signed = Some([1; 32])));
		// A block that is refused has no proof.
		let mut timed = Vec::new();
		let mut more = vec![reward(3)];
		more[0].outputs[0].amount += 1;
		assert!(prove(circuits, &template, &outputs, &last, 3, &more, &mut timed).is_err());
		assert!(!verify(
			circuits, &template, &outputs, &last, 3, &more, &proven
		));
		// Work that is less than the text has no such proof: which is
		// said, of a proof that is otherwise of the right shape.
		assert!(!refused(&|_| {}));
		assert_eq!(
			unsigned(),
			crate::tree::Tree::new(items::SIGNED, crate::hash::Domain::Signed).root()
		);
	}

	#[test]
	fn proven_bytes() {
		// A proof is read back as it was written, whatever is in it:
		// and bytes that are not one, cut short anywhere or with more
		// after, are none.
		let f = |of: u128| F(of << 100 | of);
		let zero = Zero {
			rounds: vec![[f(1), f(2)], [f(3), f(4)]],
			ends: [f(5), f(6), f(7)],
		};
		let level = Level {
			rounds: vec![[f(8), f(9)]],
			ends: vec![[f(10), f(11)], [f(12), f(13)]],
		};
		let part = Part {
			constraints: Some(zero.clone()),
			muls: None,
			bus: Some(product::Proof {
				products: vec![f(14)],
				levels: vec![level.clone(), Level::default()],
			}),
			row_rounds: vec![[f(15), f(16)]],
			row_ends: vec![f(17), f(18)],
			bit_rounds: vec![],
			bit_end: f(19),
			program_rounds: vec![[f(20), f(21)]],
			program_end: f(22),
			sums: vec![f(23); 3],
			program_sums: vec![],
		};
		let proven = BlockProof {
			signed: Some([7; 32]),
			rows: vec![0, 15, 3],
			proof: Proof {
				root: [8; 32],
				nonces: vec![1, u64::MAX],
				parts: vec![part, Part::default()],
				point_rounds: vec![[f(24), f(25)]],
				values: vec![f(26)],
				opening: Opening {
					rounds: vec![f(27), f(28)],
					nonces: vec![9],
					roots: vec![[9; 32], [10; 32]],
					last: vec![f(29)],
					leaves: vec![vec![f(30), f(31)], vec![]],
					paths: vec![vec![[11; 32]], vec![], vec![[12; 32], [13; 32]]],
					joined: vec![f(32)],
					joined_path: vec![[14; 32]],
				},
			},
		};
		let bytes = proven.to_bytes();
		assert_eq!(BlockProof::from_bytes(&bytes), Some(proven.clone()));
		for len in 0..bytes.len() {
			assert_eq!(BlockProof::from_bytes(&bytes[..len]), None, "{} bytes", len);
		}
		assert_eq!(BlockProof::from_bytes(&[&bytes[..], &[0]].concat()), None);
		// One with nothing in it, and no signatures.
		let none = BlockProof {
			signed: None,
			rows: vec![],
			proof: Proof::default(),
		};
		assert_eq!(BlockProof::from_bytes(&none.to_bytes()), Some(none));
		// A mark of whether a thing is there that is neither, and a
		// count of more things than there are bytes for.
		let mut other = bytes.clone();
		other[0] = 2;
		assert_eq!(BlockProof::from_bytes(&other), None);
		let mut other = bytes.clone();
		other[33..37].copy_from_slice(&u32::MAX.to_le_bytes());
		assert_eq!(BlockProof::from_bytes(&other), None);
		// What is no proof is not checked as one.
		let proving = Proving::new(&SMALL);
		let (chain, last) = chain(network(SMALL));
		let third = Header { height: 3, ..last };
		assert!(!proving.check(chain.outputs(), &last, &third, &[reward(3)], b"no proof"));
		assert!(!proving.check(
			chain.outputs(),
			&last,
			&third,
			&[reward(3)],
			&proven.to_bytes()
		));
		// A proof by itself, as bytes and back.
		let bytes = to_bytes(&proven.proof);
		assert_eq!(from_bytes(&bytes).as_ref(), Some(&proven.proof));
		assert_eq!(from_bytes(&bytes[..bytes.len() - 1]), None);
		assert_eq!(from_bytes(&[&bytes[..], &[0]].concat()), None);
		// And a block that is refused has none made.
		let mut more = reward(3);
		more.outputs[0].amount += 1;
		assert_eq!(
			proving.make(chain.outputs(), chain.names(), &last, &[more], None),
			None
		);
	}

	/// Proves the block of `transactions` after the last of a chain of
	/// two blocks, at the level of the chain, and checks the proof:
	/// with what it took told of.
	fn proven(circuits: &Circuits, name: &str, transactions: &[Transaction]) {
		let template = Commitment::proven(0, 2, 124);
		let (chain, last) = chain(network(circuits.work));
		let outputs = chain.outputs();
		let began = std::time::Instant::now();
		let mut timed = Vec::new();
		let made = prove(
			circuits,
			&template,
			outputs,
			&last,
			3,
			transactions,
			&mut timed,
		)
		.unwrap();
		let took = began.elapsed();
		println!(
			"{name}: proven in {took:.2?}, an opening of {} bytes",
			made.proof.opening.size()
		);
		println!("  tables of 2^{:?} rows", made.rows);
		for (part, took) in &timed {
			println!("  {part}: {took:.2?}");
		}
		let began = std::time::Instant::now();
		assert!(verify(
			circuits,
			&template,
			outputs,
			&last,
			3,
			transactions,
			&made
		));
		println!("  checked in {:.2?}", began.elapsed());
		// As bytes, and back.
		let bytes = made.to_bytes();
		println!("  {} bytes in all", bytes.len());
		assert!(bytes.len() <= crate::body::PROOF_MOST);
		assert_eq!(BlockProof::from_bytes(&bytes).as_ref(), Some(&made));
		// It is a proof of that block, after that header, from those
		// outputs: and of no other.
		let other = Header {
			time: last.time + 1,
			..last
		};
		assert!(!verify(
			circuits,
			&template,
			outputs,
			&other,
			3,
			transactions,
			&made
		));
		assert!(!verify(
			circuits,
			&template,
			&Outputs::new(),
			&last,
			3,
			transactions,
			&made
		));
		let mut more = transactions.to_vec();
		more.last_mut().unwrap().outputs[0].memo[0] ^= 1;
		assert!(!verify(
			circuits, &template, outputs, &last, 3, &more, &made
		));
		let mut wrong = made.clone();
		wrong.proof.root[0] ^= 1;
		assert!(!verify(
			circuits,
			&template,
			outputs,
			&last,
			3,
			transactions,
			&wrong
		));
	}

	#[test]
	#[ignore = "slow: proves whole blocks at the level of the chain"]
	fn proven_blocks() {
		// A block that takes what it is given and no more, and one
		// that spends two outputs besides: each proven whole, with the
		// work of the header before it as the chain has it, at the
		// level that the chain is held to.
		let circuits = Circuits::new(&Params::MAIN);
		proven(&circuits, "a block of a reward", &[reward(3)]);
		let spends = [spending(&[0, 1], subsidy(1)), reward(3)];
		proven(&circuits, "a block of two inputs", &spends);
	}
}
