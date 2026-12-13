//! A block of payments, gathered for its proofs: as three proofs, one
//! for each type of thing that a block is proven of, or as one.
//!
//! # The types
//!
//! - **Signatures**: that each input's key signed its transaction's
//!   id. What is proven is a set of entries, each a key and what it
//!   signed ([`crate::signed`]), and the proof states the set's root.
//! - **Logic**: the block's items in their order, each a row on a
//!   thread ([`crate::items`]). The proof states the hashes of the
//!   registers that the thread begins from and ends with.
//! - **State**: each thing done to the tree of outputs, a row on a
//!   thread of its own. The proof states the hashes of what is kept of
//!   the tree before and after.
//!
//! The tables of a type speak to one another on the bus, and to the
//! tables that do their work: the compressions, the ways up a tree and
//! the changes of one.
//!
//! # How the types meet
//!
//! Not on the bus, whichever way a block is proven. The logic finds
//! each signature by a way up the set, to the root that its registers
//! hold; it takes each thing that it asks of the tree into a hash, as
//! the state takes in each thing that it does. So what the proofs
//! state is held together by what lies behind the hashes ([`held`]):
//! the logic began from the set that the signatures' proof states, and
//! as a block does; it ended with nothing in hand, having made what it
//! spent and was given; and what it asked of the tree is what was done.
//!
//! # One proof, or three
//!
//! The circuits are the same. Proven as three, each type has tables of
//! its own for its work. Proven as one, the types' tables are side by
//! side and one table of each kind of work does it for all of them:
//! and the proof states what the three would.
//!
//! A block that spends nothing has no signature. It then has no proof
//! of the signatures' type, and no such tables in a proof of the
//! whole: and its logic is held to begin from the set that is empty,
//! where no entry is found.
//!
//! # Some of a block at a time
//!
//! A block that is more than one proof holds is proven in parts, each
//! of a run of its items in their order ([`crate::leaf`]). The block
//! is gone through ([`Going`]) a run at a time, and each run is
//! gathered as a block is: with a set of what is signed that is of
//! the run's own inputs, and threads that begin where the run before
//! left them. A run may end anywhere, between two transactions or
//! within one: what is in hand of a transaction is in the registers,
//! which go from one run to the next. How much of each table an item
//! takes is counted first ([`Going::taken`]), so that whoever proves
//! knows where each run is to end.

use crate::argument::Stated;
use crate::chains;
use crate::circuit::{Circuit, Table};
use crate::climb;
use crate::compression::{self, Compressions};
use crate::hash::{Digest, Domain};
use crate::items::{Doing, Item, Kind, Logic, Naming, SIGNED, Values, ended};
use crate::logic::{PUT, Refused, Registers, TAKEN};
use crate::name::Op;
use crate::names::{self, Names};
use crate::outputs::{Kept, Outputs};
use crate::payment::Transaction;
use crate::policy;
use crate::signed::{self, Signatures};
use crate::tree::{EMPTY, Tree};
use std::ops::{Add, AddAssign};

/// The circuits of every table that a block of payments is proven
/// with: they are the same for every block.
pub struct Circuits {
	pub chains: Circuit,
	pub climbs: Circuit,
	pub changes: Circuit,
	pub compressions: Circuit,
	pub signed: Circuit,
	pub head: Item,
	pub input: Item,
	pub output: Item,
	pub done: Item,
	/// The ends of the logic's thread, and of the state's.
	pub ends: [Item; 2],
}

impl Circuits {
	pub fn new() -> Self {
		Self {
			chains: chains::circuit(),
			climbs: climb::climbs(),
			changes: climb::changes(),
			compressions: compression::circuit(),
			signed: signed::circuit(SIGNED),
			head: Item::new(Kind::Head),
			input: Item::new(Kind::Input),
			output: Item::new(Kind::Output),
			done: Item::new(Kind::Done),
			ends: [Item::new(Kind::LogicEnds), Item::new(Kind::OutputsEnds)],
		}
	}
}

impl Default for Circuits {
	fn default() -> Self {
		Self::new()
	}
}

/// The types of thing that a block of payments is proven of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
	Signatures,
	Logic,
	State,
}

/// A table as it is made for a proof: its circuit, its rows and its
/// public values.
pub struct Filled<'a> {
	pub circuit: &'a Circuit,
	pub words: Vec<u32>,
	pub public: Vec<u32>,
	/// The table's program, if its circuit has one.
	pub program: &'a [u32],
}

impl<'a> Filled<'a> {
	/// A table of the rows `words`, with no public values and no
	/// program.
	pub fn new(circuit: &'a Circuit, words: Vec<u32>) -> Self {
		Self {
			circuit,
			words,
			public: Vec::new(),
			program: &[],
		}
	}

	/// The table, for whoever proves.
	pub fn table(&self) -> Table<'_> {
		Table {
			circuit: self.circuit,
			words: &self.words,
			program: self.program,
			public: &self.public,
		}
	}

	/// What is said of the table to whoever checks the proof.
	pub fn stated(&self) -> Stated<'_> {
		Stated::of(&self.table())
	}
}

/// What the proofs of a block of payments state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Said {
	/// The root of the set of what is signed: if anything is.
	pub signed: Option<Digest>,
	/// The hashes of the registers that the logic begins from and
	/// ends with.
	pub logic: [Digest; 2],
	/// The hashes of what is kept of the tree of outputs, before and
	/// after.
	pub outputs: [Digest; 2],
}

/// The words of `hashes`, one after another: as a table that states
/// them has them for its public values.
pub fn public(hashes: &[Digest]) -> Vec<u32> {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	let words = |hash: &Digest| hash.chunks_exact(4).map(word).collect::<Vec<u32>>();
	hashes.iter().flat_map(words).collect()
}

/// What lies behind the hashes that the proofs state: the registers at
/// the two ends of the logic's thread, and what is kept of the tree
/// before and after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
	pub logic: [Registers; 2],
	pub kept: [Kept; 2],
	/// What is kept of the tree of names, before and after.
	pub named: [names::Kept; 2],
}

/// Whether what the proofs of a block state, `said`, is of a block:
/// when `ends` is what lies behind the hashes. This is what holds the
/// three types together, and it is the same for a block proven as one.
///
/// What it leaves to whoever has the block's header: that the height,
/// the next position and the root before are the chain's, that the
/// block is given what a block of its height is, and that the header
/// has the root after.
pub fn held(said: &Said, ends: &Ends) -> Result<(), Refused> {
	let ([first, last], [before, after]) = (&ends.logic, &ends.kept);
	if said.logic != [first.hash(), last.hash()] || said.outputs != [before.hash(), after.hash()] {
		return Err(Refused::Stated);
	}
	// The logic begins as a block's does, from the set that the
	// signatures' proof states: or, with no such proof, from the set
	// that has nothing in it.
	let signed = said
		.signed
		.unwrap_or_else(|| Tree::new(SIGNED, Domain::Signed).root());
	let given = u64::try_from(first.spent).map_err(|_| Refused::Begun)?;
	if Registers::begin(first.height, first.next, given, signed) != Ok(*first) {
		return Err(Refused::Begun);
	}
	if *before != Kept::begin(before.root) {
		return Err(Refused::Begun);
	}
	// It ends with no transaction in hand, having made what it spent
	// and was given.
	if !last.whole() {
		return Err(Refused::NotWhole);
	}
	if last.made != last.spent {
		return Err(Refused::Amounts);
	}
	// And what it asked of the tree is what was done to it.
	if last.tree != after.tree {
		return Err(Refused::NotDone);
	}
	Ok(())
}

/// How many rows of each table something takes: of those tables whose
/// rows go by what a block has in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rows {
	pub chains: usize,
	pub signed: usize,
	pub head: usize,
	pub input: usize,
	pub output: usize,
	pub done: usize,
	pub climbs: usize,
	pub changes: usize,
	pub compressions: usize,
	/// The operations on names: the commits, the reveals, the updates
	/// and the sweeps. And the things done to the tree of names.
	pub names: [usize; 5],
	/// The inputs under policies, their conditions, and the
	/// conditions' keys.
	pub policies: [usize; 3],
}

impl Rows {
	fn all(&self) -> [usize; 17] {
		let own = [
			self.chains,
			self.signed,
			self.head,
			self.input,
			self.output,
			self.done,
			self.climbs,
			self.changes,
			self.compressions,
		];
		std::array::from_fn(|at| match at {
			0..9 => own[at],
			9..14 => self.names[at - 9],
			_ => self.policies[at - 14],
		})
	}

	/// Whether there is room for it in `room`: no more rows of any
	/// table.
	pub fn within(&self, room: &Rows) -> bool {
		self.all()
			.iter()
			.zip(room.all())
			.all(|(own, room)| *own <= room)
	}
}

impl Add for Rows {
	type Output = Rows;

	fn add(self, other: Rows) -> Rows {
		Rows {
			chains: self.chains + other.chains,
			signed: self.signed + other.signed,
			head: self.head + other.head,
			input: self.input + other.input,
			output: self.output + other.output,
			done: self.done + other.done,
			climbs: self.climbs + other.climbs,
			changes: self.changes + other.changes,
			compressions: self.compressions + other.compressions,
			names: std::array::from_fn(|at| self.names[at] + other.names[at]),
			policies: std::array::from_fn(|at| self.policies[at] + other.policies[at]),
		}
	}
}

impl AddAssign for Rows {
	fn add_assign(&mut self, other: Rows) {
		*self = *self + other;
	}
}

/// One item of a block: the head of the transaction of this number,
/// or its input, its input under a policy, its output or its
/// operation on names of the second number. An input under a policy
/// is one item with its conditions and their keys: so all of it is in
/// one part of a block's proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
	Head(usize),
	Input(usize, usize),
	Spend(usize, usize),
	Output(usize, usize),
	Operation(usize, usize),
}

/// A block of payments as it is gone through for its proofs: some of
/// its items at a time, in their order.
pub struct Going<'a> {
	/// The outputs before the block, which have what each input
	/// spends: and as the block leaves them.
	outputs: &'a Outputs,
	after: Outputs,
	transactions: &'a [Transaction],
	/// The id of each, and the hash of its covered outputs.
	ids: Vec<Digest>,
	covers: Vec<Digest>,
	steps: Vec<Step>,
	/// How many items have been gone through.
	at: usize,
	/// The tree of outputs, the logic's registers and what is kept of
	/// the tree, as those items left them. The set that the registers
	/// have is of no account: each run has its own.
	tree: Tree,
	registers: Registers,
	kept: Kept,
	/// The names, and what is kept of their tree, as those items left
	/// them.
	names: Names,
	named: names::Kept,
}

impl<'a> Going<'a> {
	/// The block of `transactions` at the height `height`, which is
	/// given `given`, when the outputs before it are `outputs` and
	/// the names `names`: with none of it gone through. A block that
	/// is refused is not gone through at all: it is applied here as it
	/// is outside a proof ([`Outputs::apply_with`]), which is what
	/// refuses it.
	pub fn begin(
		outputs: &'a Outputs,
		names: &Names,
		height: u32,
		given: u64,
		transactions: &'a [Transaction],
	) -> Result<Self, Refused> {
		// A signature that is none has no rows to be gathered as.
		if !transactions.iter().all(Transaction::signed) {
			return Err(Refused::Unsigned);
		}
		let mut after = outputs.clone();
		after.apply_with(&mut names.clone(), height, given, [0; 32], transactions)?;
		let mut steps = Vec::new();
		for (number, transaction) in transactions.iter().enumerate() {
			let (inputs, outputs) = (transaction.inputs.len(), transaction.outputs.len());
			steps.push(Step::Head(number));
			steps.extend((0..inputs).map(|input| Step::Input(number, input)));
			let policies = 0..transaction.policies.len();
			steps.extend(policies.map(|spend| Step::Spend(number, spend)));
			steps.extend((0..outputs).map(|output| Step::Output(number, output)));
			let operations = 0..transaction.operations.len();
			steps.extend(operations.map(|operation| Step::Operation(number, operation)));
		}
		Ok(Self {
			outputs,
			after,
			transactions,
			ids: transactions.iter().map(Transaction::id).collect(),
			covers: transactions.iter().map(Transaction::cover).collect(),
			steps,
			at: 0,
			tree: outputs.tree().clone(),
			registers: Registers::begin(height, outputs.next(), given, [0; 32])?,
			kept: Kept::begin(outputs.root()),
			named: names::Kept::begin(names.root()),
			names: names.clone(),
		})
	}

	/// How many items the block has, and how many are still to be gone
	/// through.
	pub fn len(&self) -> usize {
		self.steps.len()
	}

	pub fn is_empty(&self) -> bool {
		self.steps.is_empty()
	}

	pub fn left(&self) -> usize {
		self.steps.len() - self.at
	}

	/// The outputs as the whole block leaves them.
	pub fn after(&self) -> &Outputs {
		&self.after
	}

	/// The logic's registers and what is kept of the tree, as the
	/// items gone through left them.
	pub fn came_to(&self) -> (Registers, Kept) {
		(self.registers, self.kept)
	}

	/// What is kept of the tree of names, as they left it.
	pub fn named(&self) -> names::Kept {
		self.named
	}

	/// What each item of the block takes of each table, in the block's
	/// order: each gathered by itself, and let go. Nothing is gone
	/// through by this.
	pub fn taken(&self) -> Result<Vec<Rows>, Refused> {
		let mut going = Self {
			outputs: self.outputs,
			after: self.after.clone(),
			transactions: self.transactions,
			ids: self.ids.clone(),
			covers: self.covers.clone(),
			steps: self.steps.clone(),
			at: self.at,
			tree: self.tree.clone(),
			registers: self.registers,
			kept: self.kept,
			names: self.names.clone(),
			named: self.named,
		};
		let mut taken = Vec::with_capacity(going.left());
		while going.left() > 0 {
			taken.push(going.run(1)?.rows());
		}
		Ok(taken)
	}

	/// Goes through the next `count` items, and gathers them: every row
	/// of every table that the run is proven with. Its set of what is
	/// signed is of its own inputs, and its threads begin where the
	/// items before it left them.
	pub fn run(&mut self, count: usize) -> Result<Block, Refused> {
		assert!(count <= self.left(), "more items than the block has left");
		let steps = &self.steps[self.at..self.at + count];
		// The set of what is signed: an entry for each input of the
		// run, for each key that signs for an input under a policy,
		// and for each update of a name, in their order.
		let mut signatures = Signatures::new(SIGNED);
		for step in steps {
			match *step {
				Step::Input(number, input) => {
					let input = &self.transactions[number].inputs[input];
					let (key, id) = (&input.key, &self.ids[number]);
					signatures.push(&key.seed, key.height, id, &input.signature);
				}
				Step::Spend(number, spend) => {
					let spend = &self.transactions[number].policies[spend];
					let (id, cover) = (&self.ids[number], &self.covers[number]);
					for (key, signature, message) in spend.signatures(id, cover) {
						signatures.push(&key.seed, key.height, &message, signature);
					}
				}
				Step::Operation(number, operation) => {
					let operation = &self.transactions[number].operations[operation];
					if let Op::Update {
						record,
						was,
						key,
						signature,
					} = operation
					{
						signatures.push(&key.seed, key.height, &record.to_sign(was), signature);
					}
				}
				_ => {}
			}
		}
		// And each item again, as a row.
		let first = Registers {
			signed: signatures.root(),
			..self.registers
		};
		let (before, named) = (self.kept, self.named);
		let (mut logic, mut doing) = (Logic::begin(first), Doing::begin(before));
		let mut naming = Naming::begin(named);
		let mut place = 0u128;
		for step in steps {
			match *step {
				Step::Head(number) => {
					let transaction = &self.transactions[number];
					let policies = transaction.policies.len();
					let counts = [
						(transaction.inputs.len() + policies) as u32,
						policies as u32,
						transaction.outputs.len() as u32,
						transaction.operations.len() as u32,
						transaction.covered,
					];
					logic.head(counts, self.ids[number], &self.covers[number])?;
				}
				Step::Input(number, input) => {
					let input = &self.transactions[number].inputs[input];
					let found = self.outputs.record(input.position);
					let record = found.ok_or(Refused::NotThere)?;
					let beside = signatures.set().beside(place);
					let (key, index) = (input.key.hash(), input.signature.leaf);
					let leaf = logic.input(
						&key,
						input.amount,
						&record.memo,
						record.made,
						input.position,
						index,
						place,
						&beside,
					)?;
					let at = u128::from(input.position);
					doing.step(TAKEN, input.position, &leaf, &self.tree.beside(at))?;
					self.tree.put(at, EMPTY);
					place += 1;
				}
				Step::Spend(number, spend) => {
					let spend = &self.transactions[number].policies[spend];
					let found = self.outputs.record(spend.position);
					let record = found.ok_or(Refused::NotThere)?;
					// Where each of its signers' entries lies in the
					// set: one after another, as they were put there.
					let (id, cover) = (&self.ids[number], &self.covers[number]);
					let signers = spend.signatures(id, cover).len() as u128;
					let ways: Vec<(u128, Vec<Digest>)> = (place..place + signers)
						.map(|place| (place, signatures.set().beside(place)))
						.collect();
					place += signers;
					let leaf = logic.spend(spend, &record.memo, record.made, &ways)?;
					let at = u128::from(spend.position);
					doing.step(TAKEN, spend.position, &leaf, &self.tree.beside(at))?;
					self.tree.put(at, EMPTY);
				}
				Step::Output(number, output) => {
					let outputs = &self.transactions[number].outputs;
					let (at, output) = (output, &outputs[output]);
					let position = logic.registers.next;
					// One that is covered, with the hash of the
					// covered ones after it.
					let leaf = match logic.registers.covered as usize {
						0 => logic.output(output)?,
						covered => {
							let rest = policy::cover(&outputs[at + 1..at + covered]);
							logic.held(output, &rest)?
						}
					};
					let at = u128::from(position);
					doing.step(PUT, position, &leaf, &self.tree.beside(at))?;
					self.tree.put(at, leaf);
				}
				Step::Operation(number, operation) => {
					match &self.transactions[number].operations[operation] {
						Op::Commit { commit, memo } => {
							let position = logic.registers.next;
							let leaf = logic.commit(commit, memo)?;
							let at = u128::from(position);
							doing.step(PUT, position, &leaf, &self.tree.beside(at))?;
							self.tree.put(at, leaf);
						}
						Op::Reveal {
							record,
							salt,
							position,
						} => {
							let found = self.outputs.record(*position);
							let found = found.ok_or(Refused::NoCommitment)?;
							let (memo, made) = (&found.memo, found.made);
							let leaf = logic.reveal(record, salt, memo, made, *position)?;
							let at = u128::from(*position);
							doing.step(TAKEN, *position, &leaf, &self.tree.beside(at))?;
							self.tree.put(at, EMPTY);
							let at_name = record.name.place();
							let beside = self.names.beside(at_name);
							naming.step(at_name, &EMPTY, &record.hash(), &beside)?;
							self.names.put(*record);
						}
						Op::Update {
							record,
							was,
							signature,
							..
						} => {
							let old = self.names.updated(record)?;
							// (What the key signed is of the record that the
							// name has, and of no other.)
							if *was != old.hash() {
								return Err(Refused::NotOwner);
							}
							let beside = signatures.set().beside(place);
							logic.update(record, &old, signature.leaf, place, &beside)?;
							place += 1;
							let at_name = record.name.place();
							let beside = self.names.beside(at_name);
							naming.step(at_name, &old.hash(), &record.hash(), &beside)?;
							self.names.put(*record);
						}
						Op::Sweep { position } => {
							let found = self.outputs.record(*position);
							let found = found.ok_or(Refused::NotThere)?;
							let (memo, made) = (&found.memo, found.made);
							let leaf = logic.sweep(&found.commitment, memo, made, *position)?;
							let at = u128::from(*position);
							doing.step(TAKEN, *position, &leaf, &self.tree.beside(at))?;
							self.tree.put(at, EMPTY);
						}
					}
				}
			}
		}
		// The ends of the threads.
		let ends = Ends {
			logic: [first, logic.registers],
			kept: [before, doing.kept],
			named: [named, naming.kept],
		};
		let mut of_ends = [Compressions::new(), Compressions::new()];
		let (of_logic, _) = ended(&first.words(), &logic.registers.words(), &mut of_ends[0]);
		let (of_state, _) = ended(&before.words(), &doing.kept.words(), &mut of_ends[1]);
		(self.registers, self.kept) = (logic.registers, doing.kept);
		self.named = naming.kept;
		self.at += count;
		Ok(Block {
			signatures,
			logic,
			doing,
			naming,
			ends,
			rows: [of_logic, of_state],
			of_ends,
		})
	}
}

/// A block of payments, or a run of one, gathered: every row of every
/// table that it is proven with.
pub struct Block {
	pub signatures: Signatures,
	pub logic: Logic,
	pub doing: Doing,
	/// What is done to the tree of names.
	pub naming: Naming,
	pub ends: Ends,
	/// The rows of the two tables of ends, the logic's and the
	/// state's.
	rows: [Values; 2],
	/// The compressions that those two rows ask for: which are asked
	/// for only where the ends are tables of a proof.
	of_ends: [Compressions; 2],
}

impl Block {
	/// Applies the block of `transactions` at the height `height`,
	/// which is given `given`, to `outputs` ([`Outputs::apply`]), and
	/// gathers it. A block that is refused is not gathered, and leaves
	/// the outputs as they were. It is a block of payments, where no
	/// name is registered: one that reveals a name is gone through
	/// with the names ([`Going`]).
	pub fn gather(
		outputs: &mut Outputs,
		height: u32,
		given: u64,
		transactions: &[Transaction],
	) -> Result<Self, Refused> {
		let mut going = Going::begin(outputs, &Names::new(), height, given, transactions)?;
		let block = going.run(going.left())?;
		let after = going.after;
		debug_assert!(block.ends.kept[1].root == after.root());
		*outputs = after;
		Ok(block)
	}

	/// How many rows of each table it takes: of those tables that one
	/// proof of all of it has, with one table of each kind of work for
	/// all, and without what the ends of its threads ask for.
	pub fn rows(&self) -> Rows {
		let (signatures, logic, doing) = (&self.signatures, &self.logic, &self.doing);
		let naming = &self.naming;
		let asked = [&logic.asked, &doing.asked, &signatures.asked, &naming.asked];
		let changes = [&doing.changes, &signatures.changes, &naming.changes];
		Rows {
			chains: signatures.chains.len(),
			signed: signatures.len(),
			head: logic.rows[0].len(),
			input: logic.rows[1].len(),
			output: logic.rows[2].len(),
			done: doing.rows.len(),
			climbs: logic.climbs.len() + signatures.climbs.len(),
			changes: changes.iter().map(|changes| changes.len()).sum(),
			compressions: asked.iter().map(|asked| asked.len()).sum(),
			names: std::array::from_fn(|at| match at {
				4 => naming.rows.len(),
				_ => logic.rows[3 + at].len(),
			}),
			policies: std::array::from_fn(|at| logic.rows[7 + at].len()),
		}
	}

	/// What the proofs of the block state.
	pub fn said(&self) -> Said {
		let ([first, last], [before, after]) = (&self.ends.logic, &self.ends.kept);
		Said {
			signed: (!self.signatures.is_empty()).then(|| self.signatures.root()),
			logic: [first.hash(), last.hash()],
			outputs: [before.hash(), after.hash()],
		}
	}

	/// The tables of the signatures' type that are its own: the
	/// chains, and the signatures, which state the set. None, if
	/// nothing is signed.
	fn signed<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		if self.signatures.is_empty() {
			return Vec::new();
		}
		let chains = Filled::new(
			&circuits.chains,
			self.signatures.chains.rows(&circuits.chains),
		);
		let mut own = Filled::new(&circuits.signed, self.signatures.rows(&circuits.signed));
		own.public = public(&[self.signatures.root()]);
		vec![chains, own]
	}

	/// The tables of the logic's type that are its own: the three
	/// kinds of item, and the ends of the thread, which state the
	/// hashes of the registers there.
	fn items<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let kinds = [&circuits.head, &circuits.input, &circuits.output];
		let rows = kinds.into_iter().zip(&self.logic.rows);
		let mut tables: Vec<Filled> = rows
			.map(|(item, rows)| Filled::new(&item.circuit, item.rows(rows, 0)))
			.collect();
		let ends = &circuits.ends[0];
		let mut ends = Filled::new(
			&ends.circuit,
			ends.rows(std::slice::from_ref(&self.rows[0]), 0),
		);
		ends.public = public(&self.said().logic);
		tables.push(ends);
		tables
	}

	/// The tables of the state's type that are its own: the things
	/// done to the tree, and the ends of their thread, which state the
	/// hashes of what is kept there.
	fn done<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let done = Filled::new(
			&circuits.done.circuit,
			circuits.done.rows(&self.doing.rows, 0),
		);
		let ends = &circuits.ends[1];
		let mut ends = Filled::new(
			&ends.circuit,
			ends.rows(std::slice::from_ref(&self.rows[1]), 0),
		);
		ends.public = public(&self.said().outputs);
		vec![done, ends]
	}

	/// The tables of a proof of the type `of` alone: its own, and
	/// those that do its work. Of the signatures' type there are none,
	/// if nothing is signed.
	pub fn tables<'a>(&self, circuits: &'a Circuits, of: Type) -> Vec<Filled<'a>> {
		let (signatures, logic, doing) = (&self.signatures, &self.logic, &self.doing);
		let (climbs, changes, compressions) =
			(&circuits.climbs, &circuits.changes, &circuits.compressions);
		// A type's hashes, with those of the ends of its thread.
		let with = |asked: &Compressions, ends: usize| {
			let mut asked = asked.clone();
			asked.append(&self.of_ends[ends]);
			asked
		};
		let (mut tables, work) = match of {
			Type::Signatures if signatures.is_empty() => return Vec::new(),
			Type::Signatures => (
				self.signed(circuits),
				vec![
					Filled::new(climbs, signatures.climbs.rows(climbs)),
					Filled::new(changes, signatures.changes.rows(changes)),
					Filled::new(compressions, signatures.asked.rows(compressions)),
				],
			),
			Type::Logic => (
				self.items(circuits),
				vec![
					Filled::new(climbs, logic.climbs.rows(climbs)),
					Filled::new(compressions, with(&logic.asked, 0).rows(compressions)),
				],
			),
			Type::State => (
				self.done(circuits),
				vec![
					Filled::new(changes, doing.changes.rows(changes)),
					Filled::new(compressions, with(&doing.asked, 1).rows(compressions)),
				],
			),
		};
		tables.extend(work);
		tables
	}

	/// The compressions that all the types ask for, as one table does
	/// them: but those of the ends of the threads, which are asked for
	/// only where the ends are tables of the proof.
	pub fn asked_bare(&self) -> Compressions {
		let mut asked = self.logic.asked.clone();
		asked.append(&self.doing.asked);
		asked.append(&self.signatures.asked);
		asked.append(&self.naming.asked);
		asked
	}

	/// The same, with those of the ends.
	pub fn asked(&self) -> Compressions {
		let mut asked = self.asked_bare();
		asked.append(&self.of_ends[0]);
		asked.append(&self.of_ends[1]);
		asked
	}

	/// The tables of one proof of the whole block, but the one that
	/// hashes: each type's own, side by side, and one table of the
	/// ways up a tree and one of the changes, for all of them.
	pub fn own<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let (signatures, logic, doing) = (&self.signatures, &self.logic, &self.doing);
		let mut tables = self.signed(circuits);
		tables.extend(self.items(circuits));
		tables.extend(self.done(circuits));
		let mut climbs = logic.climbs.clone();
		climbs.append(&signatures.climbs);
		let mut changes = doing.changes.clone();
		changes.append(&signatures.changes);
		tables.extend([
			Filled::new(&circuits.climbs, climbs.rows(&circuits.climbs)),
			Filled::new(&circuits.changes, changes.rows(&circuits.changes)),
		]);
		tables
	}

	/// The tables of one proof of the whole block: those, and the one
	/// that hashes for all of them.
	pub fn whole<'a>(&self, circuits: &'a Circuits) -> Vec<Filled<'a>> {
		let mut tables = self.own(circuits);
		let hashes = self.asked().rows(&circuits.compressions);
		tables.push(Filled::new(&circuits.compressions, hashes));
		tables
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, prove, verify};
	use crate::circuit::{Table, balanced};
	use crate::commit::Params;
	use crate::hash::Domain;
	use crate::items::SIGNED;
	use crate::logic::{Refused, Registers};
	use crate::names::Names;
	use crate::outputs::{HEIGHT, Kept, Outputs};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::payments::{Block, Circuits, Ends, Filled, Going, Rows, Said, Type, held, public};
	use crate::signature::Secret;
	use crate::transcript::Transcript;
	use crate::tree::Tree;
	use std::sync::OnceLock;

	/// The circuits, made once for all the tests.
	fn circuits() -> &'static Circuits {
		static MADE: OnceLock<Circuits> = OnceLock::new();
		MADE.get_or_init(Circuits::default)
	}

	/// A key for the tests, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	/// An output of `amount` that is paid to the tests' key.
	fn paid(amount: u64) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [amount as u8; 20],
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

	/// Two blocks, gathered: the first makes two outputs of what it is
	/// given, and the second spends them in a transaction that leaves
	/// some of it, which another takes with what that block is given.
	fn blocks() -> &'static [Block; 2] {
		static MADE: OnceLock<[Block; 2]> = OnceLock::new();
		MADE.get_or_init(|| {
			let mut outputs = Outputs::new();
			let reward = spending(&[], vec![paid(600), paid(400)], 0);
			let first = Block::gather(&mut outputs, 1, 1000, &[reward]).unwrap();
			let block = [
				spending(&[(0, 600), (1, 400)], vec![paid(700), paid(250)], 0),
				spending(&[], vec![paid(57)], 0),
			];
			let second = Block::gather(&mut outputs, 2, 7, &block).unwrap();
			assert_eq!(outputs.next(), 5);
			assert_eq!(second.ends.kept[1].root, outputs.root());
			[first, second]
		})
	}

	/// Whether `tables` hold, and what they send is what they receive.
	fn holds(tables: &[Filled]) -> bool {
		let tables: Vec<Table> = tables.iter().map(Filled::table).collect();
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	#[test]
	fn payments_runs() {
		// A block gone through some items at a time: each run is
		// gathered as a block is, with a set of its own, and begins
		// where the run before left off. So wherever the runs end,
		// between two transactions or within one, they come to what
		// the block gathered whole comes to.
		let mut outputs = Outputs::new();
		let reward = spending(&[], vec![paid(600), paid(400)], 0);
		Block::gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		let block = [
			spending(&[(0, 600), (1, 400)], vec![paid(700), paid(250)], 0),
			spending(&[], vec![paid(57)], 0),
		];
		let mut after = outputs.clone();
		let whole = Block::gather(&mut after, 2, 7, &block).unwrap();
		let going = Going::begin(&outputs, &Names::new(), 2, 7, &block).unwrap();
		// Seven items: a head, two inputs and two outputs, and a head
		// and an output.
		assert_eq!((going.len(), going.left()), (7, 7));
		assert!(!going.is_empty());
		assert_eq!(going.after().root(), after.root());
		let taken = going.taken().unwrap();
		assert_eq!(taken.len(), 7);
		// What each item takes: a head, a row and a hash; an input, a
		// signature, a row of each thread, and its ways; an output, a
		// row of each thread and the change.
		let head = Rows {
			head: 1,
			compressions: 1,
			..Rows::default()
		};
		assert_eq!((taken[0], taken[5]), (head, head));
		let (input, output) = (taken[1], taken[3]);
		assert_eq!((input.signed, input.input, input.done), (1, 1, 1));
		assert_eq!((input.chains, input.head, input.output), (1072, 0, 0));
		assert_eq!(input.climbs, SIGNED + 2);
		assert_eq!(input.changes, SIGNED + HEIGHT);
		assert_eq!((output.output, output.done, output.changes), (1, 1, HEIGHT));
		assert_eq!((output.chains, output.signed, output.climbs), (0, 0, 0));
		assert_eq!((taken[4], taken[6]), (output, output));
		// All together, they take what the block does.
		let sum = |taken: &[Rows]| taken.iter().fold(Rows::default(), |sum, rows| sum + *rows);
		assert_eq!(sum(&taken), whole.rows());
		assert!(sum(&taken[..3]).within(&whole.rows()));
		assert!(!whole.rows().within(&sum(&taken[..6])));
		let circuits = circuits();
		let same = |ours: &Registers, theirs: &Registers| {
			let ours = Registers {
				signed: theirs.signed,
				..*ours
			};
			assert_eq!(ours, *theirs);
		};
		for runs in [vec![2, 1, 4], vec![7], vec![3, 0, 2, 2], vec![1; 7]] {
			let proven = runs.len() == 3;
			let mut going = Going::begin(&outputs, &Names::new(), 2, 7, &block).unwrap();
			let mut at = 0;
			let mut last: Option<Ends> = None;
			for count in runs {
				let (first, before) = going.came_to();
				let run = going.run(count).unwrap();
				assert_eq!(run.rows(), sum(&taken[at..at + count]));
				at += count;
				// It holds, as a block does (which is looked at for
				// runs that end within a transaction, and not for all,
				// as it takes a while): and what it states is of where
				// its threads begin and end.
				assert!(!proven || holds(&run.whole(circuits)));
				let ends = run.ends;
				same(&first, &ends.logic[0]);
				assert_eq!(before, ends.kept[0]);
				assert_eq!(going.came_to().1, ends.kept[1]);
				same(&going.came_to().0, &ends.logic[1]);
				let said = run.said();
				assert_eq!(said.logic, [ends.logic[0].hash(), ends.logic[1].hash()]);
				assert_eq!(said.outputs, [ends.kept[0].hash(), ends.kept[1].hash()]);
				// Its set is of its own inputs, and the logic begins
				// from it.
				let inputs = run.rows().input;
				assert_eq!(
					(run.signatures.len(), said.signed.is_some()),
					(inputs, inputs > 0)
				);
				assert_eq!(ends.logic[0].signed, run.signatures.root());
				// It begins where the run before ended, but for the
				// set.
				if let Some(last) = last {
					same(&last.logic[1], &ends.logic[0]);
					assert_eq!(last.kept[1], ends.kept[0]);
					assert_eq!(ends.logic[0].number, last.logic[1].number);
				}
				last = Some(ends);
			}
			// And all of them end where the block does.
			assert_eq!(going.left(), 0);
			let last = last.unwrap();
			same(&last.logic[1], &whole.ends.logic[1]);
			assert_eq!(last.kept[1], whole.ends.kept[1]);
			assert!(last.logic[1].whole() && last.logic[1].made == last.logic[1].spent);
		}
		// A run within a transaction leaves it in hand.
		let mut going = Going::begin(&outputs, &Names::new(), 2, 7, &block).unwrap();
		let run = going.run(2).unwrap();
		let left = run.ends.logic[1];
		assert!(!left.whole());
		assert_eq!((left.inputs, left.outputs, left.id), (1, 2, block[0].id()));
		// A block that is refused is not gone through: and what an
		// item takes is not counted of one.
		let twice = [block[0].clone(), block[0].clone()];
		assert_eq!(
			Going::begin(&outputs, &Names::new(), 2, 7, &twice).err(),
			Some(Refused::NotThere)
		);
		let mut unsigned = block.clone();
		unsigned[0].inputs[0].signature = key().sign(0, &[9; 32]);
		assert_eq!(
			Going::begin(&outputs, &Names::new(), 2, 7, &unsigned).err(),
			Some(Refused::Unsigned)
		);
		assert_eq!(
			Going::begin(&outputs, &Names::new(), 2, 8, &block).err(),
			Some(Refused::Amounts)
		);
	}

	#[test]
	fn payments_types() {
		// A block that spends, as three proofs: the tables of each type
		// hold with those that do its work, and with no table of
		// another type.
		let block = &blocks()[1];
		let circuits = circuits();
		let said = block.said();
		assert_eq!(held(&said, &block.ends), Ok(()));
		assert_eq!(said.signed, Some(block.signatures.root()));
		// Each type's tables with those that do its work: the set and
		// the two ends of each thread are what they state, and where.
		let types = [
			(Type::Signatures, 5, 1, public(&[said.signed.unwrap()])),
			(Type::Logic, 6, 3, public(&said.logic)),
			(Type::State, 4, 1, public(&said.outputs)),
		];
		for (of, count, at, stated) in types {
			let mut tables = block.tables(circuits, of);
			assert_eq!(tables.len(), count, "{:?}", of);
			assert!(holds(&tables), "{:?}", of);
			assert_eq!(tables[at].public, stated, "{:?}", of);
			// And no other: a table that states another thing is not
			// balanced with the rest.
			tables[at].public[3] ^= 1;
			let made: Vec<Table> = tables.iter().map(Filled::table).collect();
			assert!(!balanced(&made), "{:?}", of);
		}
		// The ends are those of the block as it is outside a proof.
		let [first, last] = &block.ends.logic;
		assert_eq!((first.number, last.number), (0, 7));
		assert_eq!((last.spent, last.made), (1007, 1007));
		assert_eq!((first.next, last.next), (2, 5));
		assert_eq!(block.ends.kept[1].number, 5);
	}

	#[test]
	fn payments_whole() {
		// The same block as one proof: every type's tables side by
		// side, with one table for each kind of work.
		let block = &blocks()[1];
		let circuits = circuits();
		let tables = block.whole(circuits);
		assert_eq!(tables.len(), 2 + 4 + 2 + 3);
		assert!(holds(&tables));
		// It states what the three proofs do.
		let said = block.said();
		let stated: Vec<&Vec<u32>> = tables
			.iter()
			.map(|table| &table.public)
			.filter(|public| !public.is_empty())
			.collect();
		assert_eq!(
			stated,
			[
				&public(&[said.signed.unwrap()]),
				&public(&said.logic),
				&public(&said.outputs)
			]
		);
		// One table hashes for all: as many compressions as the three
		// types have between them.
		let (signatures, logic, doing) = (&block.signatures, &block.logic, &block.doing);
		let asked = signatures.asked.len() + logic.asked.len() + doing.asked.len() + 16;
		// A hash for a head, 28 for an input and seven for an output;
		// and for each thing done to the tree one, and two for each
		// level of the change. With twelve for the ends of the logic's
		// thread and four for those of the tree's, where they are
		// tables of the proof.
		assert_eq!(logic.asked.len(), 2 + 2 * (7 + SIGNED) + 3 * 7);
		assert_eq!(doing.asked.len(), 5 * (1 + 2 * HEIGHT));
		assert_eq!(block.asked().len(), asked);
		assert_eq!(block.asked_bare().len(), asked - 16);
		let cols = 1usize << circuits.compressions.log_cols;
		assert_eq!(tables[10].words.len() / cols, asked.next_power_of_two());
		assert_eq!(tables[10].stated().rows, 11);
		// Without a type's tables, the rest are not balanced: what
		// that type asked for is done, and nothing asked for it.
		let mut fewer = block.whole(circuits);
		fewer.drain(2..6);
		assert!(!holds(&fewer));
	}

	#[test]
	fn payments_unspending() {
		// A block that spends nothing has no signature: so no proof of
		// that type, and no such tables in a proof of the whole.
		let block = &blocks()[0];
		let circuits = circuits();
		let said = block.said();
		assert_eq!(said.signed, None);
		assert!(block.tables(circuits, Type::Signatures).is_empty());
		for of in [Type::Logic, Type::State] {
			assert!(holds(&block.tables(circuits, of)), "{:?}", of);
		}
		let tables = block.whole(circuits);
		assert_eq!(tables.len(), 4 + 2 + 3);
		assert!(holds(&tables));
		// Its logic is held to begin from the set with nothing in it.
		assert_eq!(held(&said, &block.ends), Ok(()));
		let empty = Tree::new(SIGNED, Domain::Signed).root();
		assert_eq!(block.ends.logic[0].signed, empty);
		// One that began from a set of its prover's own making states
		// no signatures for it, and is not held.
		let mut ends = block.ends;
		ends.logic[0].signed = [5; 32];
		ends.logic[1].signed = [5; 32];
		let own = Said {
			signed: None,
			logic: [ends.logic[0].hash(), ends.logic[1].hash()],
			outputs: said.outputs,
		};
		assert_eq!(held(&own, &ends), Err(Refused::Begun));
	}

	#[test]
	fn payments_held() {
		// What holds the three proofs together: each rule of it.
		let block = &blocks()[1];
		let said = block.said();
		assert_eq!(held(&said, &block.ends), Ok(()));
		// What is stated is the hashes of the ends, each of them.
		let hashes = |ends: &Ends| Said {
			signed: said.signed,
			logic: [ends.logic[0].hash(), ends.logic[1].hash()],
			outputs: [ends.kept[0].hash(), ends.kept[1].hash()],
		};
		for part in 0..4 {
			let mut other = said;
			match part {
				0 | 1 => other.logic[part][0] ^= 1,
				_ => other.outputs[part - 2][0] ^= 1,
			}
			assert_eq!(held(&other, &block.ends), Err(Refused::Stated));
		}
		// Ends that the proofs do state, and that are not a block's.
		let refused = |change: &dyn Fn(&mut Ends)| {
			let mut ends = block.ends;
			change(&mut ends);
			held(&hashes(&ends), &ends)
		};
		assert_eq!(refused(&|_| {}), Ok(()));
		// A logic that begins with an item behind it, with something
		// made, with a transaction in hand, or with more than a block
		// can be given.
		assert_eq!(
			refused(&|ends| ends.logic[0].number = 1),
			Err(Refused::Begun)
		);
		assert_eq!(refused(&|ends| ends.logic[0].made = 1), Err(Refused::Begun));
		assert_eq!(
			refused(&|ends| ends.logic[0].outputs = 1),
			Err(Refused::Begun)
		);
		assert_eq!(
			refused(&|ends| ends.logic[0].tree = [1; 32]),
			Err(Refused::Begun)
		);
		assert_eq!(
			refused(&|ends| ends.logic[0].spent = 1 << 64),
			Err(Refused::Begun)
		);
		// One that begins from another set than the signatures' proof
		// states.
		assert_eq!(
			refused(&|ends| ends.logic[0].signed = [1; 32]),
			Err(Refused::Begun)
		);
		// A tree that begins with something done to it.
		assert_eq!(
			refused(&|ends| ends.kept[0].number = 1),
			Err(Refused::Begun)
		);
		assert_eq!(
			refused(&|ends| ends.kept[0].tree = [1; 32]),
			Err(Refused::Begun)
		);
		// A logic that ends with a transaction in hand.
		assert_eq!(
			refused(&|ends| ends.logic[1].outputs = 1),
			Err(Refused::NotWhole)
		);
		assert_eq!(
			refused(&|ends| ends.logic[1].body = [1; 32]),
			Err(Refused::NotWhole)
		);
		// One that made more than it spent and was given, or less.
		assert_eq!(
			refused(&|ends| ends.logic[1].made += 1),
			Err(Refused::Amounts)
		);
		assert_eq!(
			refused(&|ends| ends.logic[1].spent += 1),
			Err(Refused::Amounts)
		);
		// And a tree that had other things done to it than were asked.
		assert_eq!(
			refused(&|ends| ends.kept[1].tree = [1; 32]),
			Err(Refused::NotDone)
		);
		assert_eq!(
			refused(&|ends| ends.logic[1].tree = [1; 32]),
			Err(Refused::NotDone)
		);
		// Where the tree begins and ends, and where the positions do,
		// is for whoever has the header.
		assert_eq!(refused(&|ends| ends.kept[0].root = [1; 32]), Ok(()));
		let _ = (Registers::begin(1, 0, 0, [0; 32]), Kept::begin([0; 32]));
	}

	#[test]
	fn payments_refused() {
		// A block that is refused is not gathered, and leaves the
		// outputs as they were.
		let mut outputs = Outputs::new();
		let reward = spending(&[], vec![paid(600), paid(400)], 0);
		Block::gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		let before = (outputs.root(), outputs.next());
		let mut refused = |given: u64, block: &[Transaction]| {
			let refused = Block::gather(&mut outputs, 2, given, block).err();
			assert_eq!((outputs.root(), outputs.next()), before);
			refused
		};
		// One that makes more than it spends and is given.
		let more = spending(&[(0, 600)], vec![paid(601)], 0);
		assert_eq!(refused(0, &[more]), Some(Refused::Amounts));
		// One that was changed after it was signed, or whose signature
		// is of no shape that one has.
		let mut changed = spending(&[(0, 600)], vec![paid(600)], 0);
		changed.outputs[0].memo[0] ^= 1;
		assert_eq!(refused(0, &[changed]), Some(Refused::Unsigned));
		let mut short = spending(&[(0, 600)], vec![paid(600)], 0);
		short.inputs[0].signature.beside.pop();
		assert_eq!(refused(0, &[short]), Some(Refused::Unsigned));
		// One that spends what is not there.
		let absent = spending(&[(9, 600)], vec![paid(600)], 0);
		assert_eq!(refused(0, &[absent]), Some(Refused::NotThere));
		// And one that is given too much to begin from.
		assert_eq!(
			Block::gather(&mut Outputs::new(), 1 << 31, 0, &[]).err(),
			Some(Refused::Height)
		);
		// A block of nothing is a block: its threads end where they
		// begin.
		let nothing = Block::gather(&mut outputs, 2, 0, &[]).unwrap();
		assert_eq!(nothing.ends.logic[0], nothing.ends.logic[1]);
		assert_eq!(held(&nothing.said(), &nothing.ends), Ok(()));
		assert!(holds(&nothing.whole(circuits())));
	}

	/// A commitment for the tests: of no strength, and quick.
	fn template() -> Params {
		Params {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 4,
			query_bits: 0,
			round_bits: 0,
		}
	}

	/// Proves `tables`, and gives whether the proof is taken by one
	/// who is told that the tables state `stated`: the public values
	/// of those that have any, in their order.
	fn proven(tables: &[Filled], stated: &[Vec<u32>]) -> bool {
		let made: Vec<Table> = tables.iter().map(Filled::table).collect();
		let mut transcript = Transcript::new(b"payments");
		let proof = prove(&template(), &made, None, &mut transcript);
		let mut public = stated.iter();
		let mut told: Vec<Stated> = tables.iter().map(Filled::stated).collect();
		for told in told.iter_mut().filter(|told| !told.public.is_empty()) {
			told.public = public.next().expect("a public value for each");
		}
		let mut transcript = Transcript::new(b"payments");
		verify(&template(), &told, None, &proof, &mut transcript)
	}

	#[test]
	#[ignore = "slow: proves a block of payments both ways"]
	fn payments_proven() {
		// A block that spends, proven as three proofs and as one: each
		// is taken for what the block is said to state, and for nothing
		// else.
		let block = &blocks()[1];
		let circuits = circuits();
		let said = block.said();
		assert_eq!(held(&said, &block.ends), Ok(()));
		let signed = public(&[said.signed.unwrap()]);
		let (logic, outputs) = (public(&said.logic), public(&said.outputs));
		let other = |public: &[u32]| {
			let mut other = public.to_vec();
			other[5] ^= 1;
			other
		};
		for (of, stated) in [
			(Type::Signatures, &signed),
			(Type::Logic, &logic),
			(Type::State, &outputs),
		] {
			let tables = block.tables(circuits, of);
			assert!(proven(&tables, std::slice::from_ref(stated)), "{:?}", of);
			assert!(!proven(&tables, &[other(stated)]), "{:?}", of);
		}
		let tables = block.whole(circuits);
		let stated = [signed, logic, outputs];
		assert!(proven(&tables, &stated));
		for at in 0..3 {
			let mut wrong = stated.clone();
			wrong[at] = other(&stated[at]);
			assert!(!proven(&tables, &wrong), "stated {}", at);
		}
		// And the block that spends nothing, as one proof.
		let block = &blocks()[0];
		let said = block.said();
		assert!(proven(
			&block.whole(circuits),
			&[public(&said.logic), public(&said.outputs)]
		));
	}
}
