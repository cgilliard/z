//! A block of payments, gathered for its proof: every row of every
//! table that the payments of a block are proven with, which a block's
//! proof has with the rest of the block ([`crate::leaf`]).
//!
//! # What is gathered
//!
//! - **Signatures**: that each input's key signed its transaction's
//!   id. What is proven is a set of entries, each a key and what it
//!   signed ([`crate::signed`]).
//! - **Logic**: the block's items in their order, each a row on a
//!   thread ([`crate::items`]), from the registers that the thread
//!   begins from to those that it ends with.
//! - **State**: each thing done to the tree of outputs, a row on a
//!   thread of its own, and to the tree of names.
//!
//! The tables speak to one another on the bus, and to the tables that
//! do their work: the compressions, the ways up a tree and the changes
//! of one. The logic finds each signature by a way up the set, to the
//! root that its registers hold; it takes each thing that it asks of
//! the tree into a hash, as the state takes in each thing that it
//! does. What holds the threads to a block, at their two ends, is the
//! root of the block's proof ([`crate::items`]).
//!
//! A block that spends nothing has no signature, and no such rows: its
//! logic begins from the set that is empty, where no entry is found.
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
use crate::hash::Digest;
use crate::items::{Doing, Item, Kind, Logic, Naming, SIGNED};
use crate::logic::{PUT, Refused, Registers, TAKEN};
use crate::name::Op;
use crate::names::{self, Names};
use crate::outputs::{Kept, Outputs};
use crate::payment::Transaction;
use crate::policy;
use crate::signed::Signatures;
use crate::tree::{EMPTY, Tree};
use std::ops::{Add, AddAssign};

/// The circuits of every table that a block of payments is proven
/// with: they are the same for every block.
pub struct Circuits {
	pub chains: Circuit,
	pub climbs: Circuit,
	pub changes: Circuit,
	pub compressions: Circuit,
	pub head: Item,
	pub input: Item,
	pub output: Item,
	pub done: Item,
}

impl Circuits {
	pub fn new() -> Self {
		Self {
			chains: chains::circuit(),
			climbs: climb::climbs(),
			changes: climb::changes(),
			compressions: compression::circuit(),
			head: Item::new(Kind::Head),
			input: Item::new(Kind::Input),
			output: Item::new(Kind::Output),
			done: Item::new(Kind::Done),
		}
	}
}

impl Default for Circuits {
	fn default() -> Self {
		Self::new()
	}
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
		(self.registers, self.kept) = (logic.registers, doing.kept);
		self.named = naming.kept;
		self.at += count;
		Ok(Block {
			signatures,
			logic,
			doing,
			naming,
			ends,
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
}

impl Block {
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

	/// The root of the set of what is signed: if anything is.
	pub fn signed(&self) -> Option<Digest> {
		(!self.signatures.is_empty()).then(|| self.signatures.root())
	}

	/// The compressions that all the types ask for, as one table does
	/// them.
	pub fn asked_bare(&self) -> Compressions {
		let mut asked = self.logic.asked.clone();
		asked.append(&self.doing.asked);
		asked.append(&self.signatures.asked);
		asked.append(&self.naming.asked);
		asked
	}
}

#[cfg(test)]
mod test {
	use crate::hash::Digest;
	use crate::items::SIGNED;
	use crate::logic::{Refused, Registers};
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::outputs::{HEIGHT, Outputs};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::payments::{Block, Ends, Going, Rows};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::signature::{Public, Secret, Signature};
	use crate::{body, pool};
	use std::panic::{AssertUnwindSafe, catch_unwind};
	use std::sync::OnceLock;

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

	/// Applies the block of `transactions` at the height `height`,
	/// which is given `given`, to `outputs`, and gathers it whole. A
	/// block that is refused is not gathered, and leaves the outputs
	/// as they were.
	fn gather(
		outputs: &mut Outputs,
		height: u32,
		given: u64,
		transactions: &[Transaction],
	) -> Result<Block, Refused> {
		let mut going = Going::begin(outputs, &Names::new(), height, given, transactions)?;
		let block = going.run(going.left())?;
		*outputs = going.after;
		Ok(block)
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
		gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		let block = [
			spending(&[(0, 600), (1, 400)], vec![paid(700), paid(250)], 0),
			spending(&[], vec![paid(57)], 0),
		];
		let mut after = outputs.clone();
		let whole = gather(&mut after, 2, 7, &block).unwrap();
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
		let same = |ours: &Registers, theirs: &Registers| {
			let ours = Registers {
				signed: theirs.signed,
				..*ours
			};
			assert_eq!(ours, *theirs);
		};
		for runs in [vec![2, 1, 4], vec![7], vec![3, 0, 2, 2], vec![1; 7]] {
			let mut going = Going::begin(&outputs, &Names::new(), 2, 7, &block).unwrap();
			let mut at = 0;
			let mut last: Option<Ends> = None;
			for count in runs {
				let (first, before) = going.came_to();
				let run = going.run(count).unwrap();
				assert_eq!(run.rows(), sum(&taken[at..at + count]));
				at += count;
				// What it has for its ends is where its threads begin
				// and end.
				let ends = run.ends;
				same(&first, &ends.logic[0]);
				assert_eq!(before, ends.kept[0]);
				assert_eq!(going.came_to().1, ends.kept[1]);
				same(&going.came_to().0, &ends.logic[1]);
				// Its set is of its own inputs, and the logic begins
				// from it.
				let inputs = run.rows().input;
				assert_eq!(
					(run.signatures.len(), run.signed().is_some()),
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
	fn payments_refused() {
		// A block that is refused is not gathered, and leaves the
		// outputs as they were.
		let mut outputs = Outputs::new();
		let reward = spending(&[], vec![paid(600), paid(400)], 0);
		gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		let before = (outputs.root(), outputs.next());
		let mut refused = |given: u64, block: &[Transaction]| {
			let refused = gather(&mut outputs, 2, given, block).err();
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
			gather(&mut Outputs::new(), 1 << 31, 0, &[]).err(),
			Some(Refused::Height)
		);
		// A block of nothing is a block: its threads end where they
		// begin.
		let nothing = gather(&mut outputs, 2, 0, &[]).unwrap();
		assert_eq!(nothing.ends.logic[0], nothing.ends.logic[1]);
		assert_eq!(nothing.signed(), None);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn payments_key_of_no_levels_stops_no_gatherer() {
		// A key of no levels: one one-time key, whose hash is the
		// key's own root, there being no way up from it. Anyone can
		// make one, and have an output paid to it.
		let seed = key().public().seed;
		let root = key().sign(0, &[0; 32]).one_time(&seed, &[0; 32]);
		let bare = Public {
			root,
			seed,
			height: 0,
		};
		let mut outputs = Outputs::new();
		let to = Output {
			key: bare.hash(),
			amount: 1000,
			memo: [0; 20],
		};
		let reward = Transaction {
			outputs: vec![to],
			..Transaction::default()
		};
		gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		// And one that spends it: signed by that one-time key, with
		// nothing beside the way, as the key has no levels.
		let made = vec![paid(1000)];
		let id = Transaction::id_of(&[(commitment(&bare.hash(), 1000), 0)], &made);
		let mut signature = key().sign(0, &id);
		signature.beside.clear();
		let input = Input {
			key: bare,
			amount: 1000,
			position: 0,
			signature,
		};
		let spend = Transaction {
			inputs: vec![input],
			outputs: made,
			..Transaction::default()
		};
		// As it comes from a peer: read, and held to what a pool holds
		// a transaction to. Refused there, it comes to no miner, and
		// all is well.
		let names = Names::new();
		let held = |read: &Vec<Transaction>| {
			let holds = |transaction| pool::holds(transaction, (&outputs, &names), 2).is_ok();
			read.iter().all(holds)
		};
		let Some(read) = body::decode(&body::encode(&[spend])).filter(held) else {
			return;
		};
		// But what a pool holds, a miner gathers to see what room it
		// takes: and whatever that comes to, a block or a refusal, the
		// thread that gathers it is to go on.
		let gathered = catch_unwind(AssertUnwindSafe(|| {
			let going = Going::begin(&outputs, &names, 2, 0, &read);
			going.and_then(|going| going.taken()).is_ok()
		}));
		assert!(
			gathered.is_ok(),
			"a key of no levels was read and held by the pool, and stopped the thread that gathered it"
		);
	}

	/// The key of no levels that the first one-time key of the tests'
	/// key is by itself: its hash is the root, and there is no way up.
	fn bare() -> Public {
		let seed = key().public().seed;
		Public {
			root: key().sign(0, &[0; 32]).one_time(&seed, &[0; 32]),
			seed,
			height: 0,
		}
	}

	/// That key's signature of `message`: the one-time key's, with
	/// nothing beside the way.
	fn bare_signed(message: &Digest) -> Signature {
		let mut signature = key().sign(0, message);
		signature.beside.clear();
		signature
	}

	/// Whether the thread that gathers `spend` goes on, for a block of
	/// the height two after `outputs` and `names`: when the
	/// transaction is as it comes from a peer, read, and held to what
	/// a pool holds one to. One that is refused there comes to no
	/// miner, and all is well. What a pool holds, a miner gathers to
	/// see what room it takes: and whatever that comes to, a block or
	/// a refusal, the thread is to go on.
	fn gatherer_goes_on(outputs: &Outputs, names: &Names, spend: Transaction) -> bool {
		let held = |read: &Vec<Transaction>| {
			let holds = |transaction| pool::holds(transaction, (outputs, names), 2).is_ok();
			read.iter().all(holds)
		};
		let Some(read) = body::decode(&body::encode(&[spend])).filter(held) else {
			return true;
		};
		catch_unwind(AssertUnwindSafe(|| {
			let going = Going::begin(outputs, names, 2, 0, &read);
			going.and_then(|going| going.taken()).is_ok()
		}))
		.is_ok()
	}

	/// The outputs after a first block that makes one output of a
	/// thousand under `policy`, at the position nothing.
	fn under(policy: &Policy) -> Outputs {
		let mut outputs = Outputs::new();
		let to = Output {
			key: policy.root(),
			amount: 1000,
			memo: [0; 20],
		};
		let reward = Transaction {
			outputs: vec![to],
			..Transaction::default()
		};
		gather(&mut outputs, 1, 1000, &[reward]).unwrap();
		outputs
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn payments_policy_signer_of_no_levels_stops_no_gatherer() {
		// As the key that an output is paid to, so a key that signs for
		// an output under a policy: a policy names its keys by their
		// hashes, and anyone can make one that names the hash of a key
		// of no levels, and have an output paid to it. It is not the
		// input's key that is of no levels here, but a signer's: which
		// is read apart, and found signed apart.
		let bare = bare();
		let one = Condition::Signed {
			by: 1,
			keys: vec![bare.hash()],
		};
		let policy = Policy(vec![vec![one]]);
		let outputs = under(&policy);
		// And the transaction that spends it, with that key for its
		// one signer.
		let mut spend = Transaction {
			outputs: vec![paid(1000)],
			policies: vec![Spend::of(&policy, 0, 1000, 0).unwrap()],
			..Transaction::default()
		};
		let signer = Some((bare, bare_signed(&spend.id())));
		spend.policies[0].shown = vec![Shown::Signers(vec![signer])];
		assert!(
			gatherer_goes_on(&outputs, &Names::new(), spend),
			"a signer of no levels under a policy was read and held by the pool, and stopped the thread that gathered it"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn payments_channel_signer_of_no_levels_stops_no_gatherer() {
		// A channel's keys sign no transaction, but the channel, its
		// state and the covered outputs: each with the one-time key of
		// the state's number. A key of no levels has the one, so it
		// signs the state of the number nothing: and that is a spend
		// that a pool holds, of an output that anyone can have made.
		let (bare, channel) = (bare(), [7; 32]);
		let keys = Condition::Rebind {
			by: 1,
			keys: vec![bare.hash()],
			channel,
		};
		let policy = Policy(vec![vec![keys]]);
		let outputs = under(&policy);
		let mut spend = Transaction {
			outputs: vec![paid(1000)],
			policies: vec![Spend::of(&policy, 0, 1000, 0).unwrap()],
			covered: 1,
			..Transaction::default()
		};
		let message = policy::rebind(&channel, &spend.cover(), 0);
		let signer = Some((bare, bare_signed(&message)));
		spend.policies[0].shown = vec![Shown::Signers(vec![signer])];
		assert!(
			gatherer_goes_on(&outputs, &Names::new(), spend),
			"a channel's signer of no levels was read and held by the pool, and stopped the thread that gathered it"
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn payments_name_owner_of_no_levels_stops_no_gatherer() {
		// A name is owned by the hash of a key, which whoever reveals
		// the name says: so anyone can have a name that a key of no
		// levels owns. Its update spends nothing: it is that key's
		// signature of what the record is to become, and no input's.
		let bare = bare();
		let was = Record {
			name: Name::new("carol").unwrap(),
			owner: bare.hash(),
			value: [3; 32],
			memo: [0; 32],
		};
		let mut names = Names::new();
		names.put(was);
		let outputs = Outputs::new();
		// The update, to another owner: as a name is given away.
		let record = Record {
			owner: key().public().hash(),
			..was
		}
		.with_serial(1);
		let update = Op::Update {
			record,
			was: was.hash(),
			key: bare,
			signature: bare_signed(&record.to_sign(&was.hash())),
		};
		let named = Transaction {
			operations: vec![update],
			..Transaction::default()
		};
		assert!(
			gatherer_goes_on(&outputs, &names, named),
			"an update by a key of no levels was read and held by the pool, and stopped the thread that gathered it"
		);
	}
}
