//! The chain's outputs: those that are not spent, as a tree of their
//! leaves by position ([`crate::tree`]), and what a block does to
//! them, as it is outside any proof.
//!
//! # The tree
//!
//! A position for each output that was ever made, in the order that
//! they were made: 41 bits of them. An output's leaf is put at the
//! next position when it is made, and taken out when it is spent, so
//! that the place is empty again: and stays so, as positions are not
//! used twice. The root of the tree is what a block's header says the
//! outputs are, after it.
//!
//! # What a block does to it
//!
//! One thing at a time, each a step from what is [`Kept`] to what is
//! kept after: a leaf taken out, which must be there, or a leaf put
//! in, where none is. The step makes the root anew, by the hashes
//! beside the leaf's way up, and takes what it did into a hash. The
//! logic of the block makes the same hash, of what its inputs and
//! outputs ask of the tree ([`crate::logic`]): so what was asked is
//! what was done, and nothing else was. In a proof a step is a row,
//! and the two hashes are held to be one.
//!
//! [`Outputs::apply`] is the whole of it for a block of payments: the
//! logic's steps and the tree's, together.

use crate::hash::{Digest, Domain, hash_in};
use crate::logic::{CAPACITY, PUT, Refused, Registers, TAKEN, to_tree};
use crate::payment::{self, MEMO, Transaction};
use crate::tree::{self, EMPTY, Tree};
use std::collections::BTreeMap;

/// How many bytes an output is, where all of them are written.
const RECORD: usize = 72;

/// How many levels the tree of outputs has.
pub const HEIGHT: usize = 41;

/// An output that is not spent, as whoever keeps the tree has it: all
/// that its leaf is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
	pub commitment: Digest,
	pub memo: [u8; MEMO],
	pub amount: u64,
	/// The height of the block that made it.
	pub made: u32,
}

impl Record {
	pub fn leaf(&self) -> Digest {
		payment::leaf(&self.commitment, &self.memo, self.amount, self.made)
	}
}

/// What a step on the tree leaves for the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
	/// How many steps there have been.
	pub number: u32,
	/// The root of the tree.
	pub root: Digest,
	/// The hash of all that has been done to it.
	pub tree: Digest,
}

/// How many words what is kept is, as it is on the bus and as it is
/// hashed.
pub const WORDS: usize = 17;

impl Kept {
	/// What a block begins from, when the tree has the root `root`.
	pub fn begin(root: Digest) -> Self {
		Self {
			number: 0,
			root,
			tree: [0; 32],
		}
	}

	/// What is kept as words, in the order that they are on the bus.
	pub fn words(&self) -> [u32; WORDS] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let hashes = self.root.chunks_exact(4).chain(self.tree.chunks_exact(4));
		let words: Vec<u32> = std::iter::once(self.number)
			.chain(hashes.map(word))
			.collect();
		words.try_into().expect("so many words")
	}

	/// The hash of what is kept: what a proof states of where a run of
	/// steps begins, or ends.
	pub fn hash(&self) -> Digest {
		let bytes: Vec<u8> = self
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		hash_in(Domain::Thread, &[&bytes])
	}

	/// One thing done: the leaf `leaf` taken out at `position`, or put
	/// in there, as `what` says, where `beside` are the hashes beside
	/// its way up. It is refused if the tree is not, there, what the
	/// step is to find: the leaf, to take it out, or nothing, to put
	/// it in.
	pub fn step(
		&self,
		what: u32,
		position: u64,
		leaf: &Digest,
		beside: &[Digest],
	) -> Result<Self, Refused> {
		let (old, new) = match what {
			TAKEN => (*leaf, EMPTY),
			_ => (EMPTY, *leaf),
		};
		let shaped = beside.len() == HEIGHT && position < CAPACITY;
		let place = u128::from(position);
		if !shaped || tree::climb(Domain::Outputs, &old, place, beside) != self.root {
			return Err(Refused::NotThere);
		}
		Ok(Self {
			number: self.number + 1,
			root: tree::climb(Domain::Outputs, &new, place, beside),
			tree: to_tree(&self.tree, what, position, leaf),
		})
	}
}

/// The outputs that are not spent.
#[derive(Clone, Debug)]
pub struct Outputs {
	tree: Tree,
	/// The position that the next output takes.
	next: u64,
	records: BTreeMap<u64, Record>,
}

impl Default for Outputs {
	fn default() -> Self {
		Self::new()
	}
}

/// What a block of payments came to: the registers that its logic
/// ended with, and what was kept of the tree at the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
	pub logic: Registers,
	pub kept: Kept,
}

impl Outputs {
	/// No outputs yet.
	pub fn new() -> Self {
		Self {
			tree: Tree::new(HEIGHT, Domain::Outputs),
			next: 0,
			records: BTreeMap::new(),
		}
	}

	/// The root of the tree.
	pub fn root(&self) -> Digest {
		self.tree.root()
	}

	/// The tree.
	pub fn tree(&self) -> &Tree {
		&self.tree
	}

	/// The position that the next output takes.
	pub fn next(&self) -> u64 {
		self.next
	}

	/// The output at `position`, if one is there and not spent.
	pub fn record(&self, position: u64) -> Option<&Record> {
		self.records.get(&position)
	}

	/// The outputs as bytes, for a node that begins from them and
	/// applies no block before: the next position (8), how many there
	/// are (8), and each in the order of its position: the position
	/// (8), what it is paid to (32), its bytes (20), its amount (8) and
	/// the height that it was made at (4). Numbers are the lowest byte
	/// first.
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(16 + RECORD * self.records.len());
		bytes.extend(self.next.to_le_bytes());
		bytes.extend((self.records.len() as u64).to_le_bytes());
		for (position, record) in &self.records {
			bytes.extend(position.to_le_bytes());
			bytes.extend(record.commitment);
			bytes.extend(record.memo);
			bytes.extend(record.amount.to_le_bytes());
			bytes.extend(record.made.to_le_bytes());
		}
		bytes
	}

	/// The outputs that `bytes` are: none, if they are not outputs as
	/// they are written, each at a position after the one before and
	/// before the next that is to be taken. The tree is made again
	/// from them, and so is its root: which is for whoever takes them
	/// to hold to what a header states.
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		let number = |at: usize| Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?));
		let (next, count) = (number(0)?, number(8)?);
		if next > CAPACITY || bytes.len() as u64 != 16 + count.checked_mul(RECORD as u64)? {
			return None;
		}
		let mut outputs = Self::new();
		outputs.next = next;
		let mut last = None;
		for record in bytes[16..].chunks_exact(RECORD) {
			let position = u64::from_le_bytes(record[..8].try_into().ok()?);
			if last.is_some_and(|last| position <= last) || position >= next {
				return None;
			}
			last = Some(position);
			let record = Record {
				commitment: record[8..40].try_into().ok()?,
				memo: record[40..60].try_into().ok()?,
				amount: u64::from_le_bytes(record[60..68].try_into().ok()?),
				made: u32::from_le_bytes(record[68..72].try_into().ok()?),
			};
			outputs.tree.put(u128::from(position), record.leaf());
			outputs.records.insert(position, record);
		}
		Some(outputs)
	}

	/// Takes back a block that was applied: the outputs that it spent,
	/// `taken`, are there again, each at its position, and those that
	/// it made are not, so that the next position is `next` as it was
	/// before the block.
	pub fn undo(&mut self, taken: &[(u64, Record)], next: u64) {
		for position in next..self.next {
			self.tree.put(u128::from(position), EMPTY);
			self.records.remove(&position);
		}
		self.next = next;
		for (position, record) in taken {
			self.tree.put(u128::from(*position), record.leaf());
			self.records.insert(*position, *record);
		}
	}

	/// The hashes beside the way up from `position`.
	pub fn beside(&self, position: u64) -> Vec<Digest> {
		self.tree.beside(u128::from(position))
	}

	/// Applies the block of `transactions` at the height `height`,
	/// which is given `given` to begin with: all of it, or if any step
	/// is refused, nothing. What it makes is to be what it spends and
	/// is given: whatever the transactions leave is some transaction's
	/// to take, and none of it is left. `signed` is the root of what is known to
	/// be signed, which is carried and not looked at: every input's
	/// signature is checked as it is.
	pub fn apply(
		&mut self,
		height: u32,
		given: u64,
		signed: Digest,
		transactions: &[Transaction],
	) -> Result<Applied, Refused> {
		let mut after = self.clone();
		let mut logic = Registers::begin(height, self.next, given, signed)?;
		let mut kept = Kept::begin(self.root());
		for transaction in transactions {
			if !transaction.signed() {
				return Err(Refused::Unsigned);
			}
			let counts = [
				transaction.inputs.len() as u32,
				0,
				transaction.outputs.len() as u32,
				0,
				0,
			];
			logic = logic.head(counts, transaction.id())?;
			for input in &transaction.inputs {
				// The output that it names: one that is there, and is
				// of that key and that amount.
				let found = after.records.get(&input.position).copied();
				let record = found.filter(|record| record.commitment == input.commitment());
				let record = record.ok_or(Refused::NotThere)?;
				let key = input.key.hash();
				let (next, leaf) = logic.input(
					&key,
					input.amount,
					&record.memo,
					record.made,
					input.position,
				)?;
				kept = kept.step(TAKEN, input.position, &leaf, &after.beside(input.position))?;
				after.tree.put(u128::from(input.position), EMPTY);
				after.records.remove(&input.position);
				logic = next;
			}
			for output in &transaction.outputs {
				let position = logic.next;
				let (next, leaf) = logic.output(output)?;
				kept = kept.step(PUT, position, &leaf, &after.beside(position))?;
				after.tree.put(u128::from(position), leaf);
				let record = Record {
					commitment: output.commitment(),
					memo: output.memo,
					amount: output.amount,
					made: height,
				};
				after.records.insert(position, record);
				after.next = position + 1;
				logic = next;
			}
		}
		if !logic.whole() {
			return Err(Refused::NotWhole);
		}
		if logic.made != logic.spent {
			return Err(Refused::Amounts);
		}
		debug_assert!(kept.root == after.root() && kept.tree == logic.tree);
		*self = after;
		Ok(Applied { logic, kept })
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::logic::{PUT, Refused, TAKEN, to_tree};
	use crate::outputs::{HEIGHT, Kept, Outputs, Record, WORDS};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::signature::Secret;
	use crate::tree::{EMPTY, Tree};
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
		}
	}

	#[test]
	fn outputs_kept() {
		// What is kept is in its words and its hash: and a step makes
		// the root anew, and takes what it did into the hash.
		let kept = Kept::begin([3; 32]);
		assert_eq!(kept.words().len(), WORDS);
		for other in [
			Kept { number: 1, ..kept },
			Kept {
				root: [4; 32],
				..kept
			},
			Kept {
				tree: [1; 32],
				..kept
			},
		] {
			assert_ne!(other.words(), kept.words());
			assert_ne!(other.hash(), kept.hash());
		}
		let bytes: Vec<u8> = kept
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		assert_eq!(kept.hash(), hash_in(Domain::Thread, &[&bytes]));

		let mut tree = Tree::new(HEIGHT, Domain::Outputs);
		let kept = Kept::begin(tree.root());
		let beside = tree.beside(5);
		let put = kept.step(PUT, 5, &[9; 32], &beside).unwrap();
		tree.put(5, [9; 32]);
		assert_eq!((put.number, put.root), (1, tree.root()));
		assert_eq!(put.tree, to_tree(&[0; 32], PUT, 5, &[9; 32]));
		// Where a leaf is, none is put: and what is not there is not
		// taken out, nor at another place, nor by a way that is not
		// the tree's.
		assert_eq!(put.step(PUT, 5, &[8; 32], &beside), Err(Refused::NotThere));
		assert_eq!(
			put.step(TAKEN, 5, &[8; 32], &beside),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 4, &[9; 32], &beside),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 5, &[9; 32], &beside[1..]),
			Err(Refused::NotThere)
		);
		assert_eq!(
			put.step(TAKEN, 5 + (1 << 41), &[9; 32], &beside),
			Err(Refused::NotThere)
		);
		let taken = put.step(TAKEN, 5, &[9; 32], &beside).unwrap();
		assert_eq!((taken.number, taken.root), (2, kept.root));
		assert_eq!(taken.tree, to_tree(&put.tree, TAKEN, 5, &[9; 32]));
	}

	#[test]
	fn outputs_blocks() {
		// Three blocks: outputs made from what the first is given, then
		// spent, then what those made spent in their turn.
		let mut outputs = Outputs::default();
		assert_eq!(
			(outputs.next(), outputs.root()),
			(0, Tree::new(HEIGHT, Domain::Outputs).root())
		);
		let signed = [0; 32];
		// With no input, what is made is what the block is given.
		let reward = spending(&[], vec![paid(600), paid(400)], 0);
		let first = outputs
			.apply(1, 1000, signed, std::slice::from_ref(&reward))
			.unwrap();
		assert_eq!((first.logic.spent, first.logic.made), (1000, 1000));
		assert_eq!((outputs.next(), first.logic.next), (2, 2));
		assert_eq!(first.kept.root, outputs.root());
		assert_eq!(first.kept.tree, first.logic.tree);
		assert_eq!((first.kept.number, first.logic.number), (2, 3));
		let record = Record {
			commitment: paid(600).commitment(),
			memo: [600u64 as u8; 20],
			amount: 600,
			made: 1,
		};
		assert_eq!(outputs.record(0), Some(&record));
		assert_eq!(outputs.root(), {
			let mut tree = Tree::new(HEIGHT, Domain::Outputs);
			tree.put(0, record.leaf());
			tree.put(1, paid(400).leaf(1));
			tree.root()
		});
		// Both spent, in two transactions: one pays a fee.
		let block = [
			spending(&[(0, 600)], vec![paid(350), paid(200)], 0),
			spending(&[(1, 400)], vec![paid(450)], 1),
		];
		let second = outputs.apply(2, 0, signed, &block).unwrap();
		assert_eq!((second.logic.spent, second.logic.made), (1000, 1000));
		assert_eq!(outputs.next(), 5);
		assert!(outputs.record(0).is_none() && outputs.record(1).is_none());
		assert_eq!(
			outputs.record(4).map(|record| (record.amount, record.made)),
			Some((450, 2))
		);
		// The places that were spent are empty again: the tree is of
		// the three that are left.
		let mut tree = Tree::new(HEIGHT, Domain::Outputs);
		for (position, amount) in [(2u128, 350), (3, 200), (4, 450)] {
			tree.put(position, paid(amount).leaf(2));
		}
		assert_eq!(outputs.root(), tree.root());
		assert_eq!(tree.leaf(0), EMPTY);
		let third = outputs
			.apply(
				3,
				0,
				signed,
				&[spending(
					&[(2, 350), (4, 450)],
					vec![paid(700), paid(100)],
					2,
				)],
			)
			.unwrap();
		assert_eq!((third.logic.spent, third.logic.made), (800, 800));
		assert_eq!(outputs.next(), 7);
	}

	#[test]
	fn outputs_refuses() {
		// What a block may not do: and one that is refused leaves the
		// outputs as they were.
		let mut outputs = Outputs::new();
		let signed = [0; 32];
		outputs
			.apply(
				1,
				1000,
				signed,
				&[spending(&[], vec![paid(600), paid(400)], 0)],
			)
			.unwrap();
		let before = (outputs.root(), outputs.next());
		let mut refused = |height: u32, block: &[Transaction]| {
			let refused = outputs.apply(height, 0, signed, block).unwrap_err();
			assert_eq!((outputs.root(), outputs.next()), before);
			refused
		};
		// An output spent twice, in one transaction or in two.
		assert_eq!(
			refused(2, &[spending(&[(0, 600), (0, 600)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		let twice = [
			spending(&[(0, 600)], vec![paid(1)], 0),
			spending(&[(0, 600)], vec![paid(2)], 1),
		];
		assert_eq!(refused(2, &twice), Refused::NotThere);
		// One that is not there; one of another amount than was made.
		assert_eq!(
			refused(2, &[spending(&[(7, 600)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		assert_eq!(
			refused(2, &[spending(&[(0, 601)], vec![paid(1)], 0)]),
			Refused::NotThere
		);
		// One that this block makes: it is there by then, and is too
		// new to spend.
		let own = [
			spending(&[(0, 600)], vec![paid(500)], 0),
			spending(&[(2, 500)], vec![paid(1)], 1),
		];
		assert_eq!(refused(2, &own), Refused::TooNew);
		// One made in the block of this very height: which cannot be,
		// and is refused all the same.
		assert_eq!(
			refused(1, &[spending(&[(0, 600)], vec![paid(1)], 0)]),
			Refused::TooNew
		);
		// A transaction that was changed after it was signed.
		let mut changed = spending(&[(0, 600)], vec![paid(1)], 0);
		changed.outputs[0].amount = 599;
		assert_eq!(refused(2, &[changed]), Refused::Unsigned);
		// An output of no amount.
		assert_eq!(
			refused(2, &[spending(&[(0, 600)], vec![paid(0)], 0)]),
			Refused::NoAmount
		);
		// A block that makes less than it spends, or more.
		for amount in [599, 601] {
			assert_eq!(
				refused(2, &[spending(&[(0, 600)], vec![paid(amount)], 0)]),
				Refused::Amounts
			);
		}
		// And after all that, the output is spent as it should be.
		assert!(
			outputs
				.apply(2, 0, signed, &[spending(&[(0, 600)], vec![paid(600)], 0)])
				.is_ok()
		);
	}

	#[test]
	fn outputs_bytes() {
		// The outputs are read back as they were written: their root,
		// their next position, and each of them. With none, and with
		// some of which some are spent.
		let none = Outputs::new();
		assert_eq!(none.to_bytes(), [0; 16]);
		assert_eq!(
			Outputs::from_bytes(&[0; 16]).map(|outputs| outputs.root()),
			Some(none.root())
		);
		let mut outputs = Outputs::new();
		let made = spending(&[], (1..=5).map(|amount| paid(100 * amount)).collect(), 0);
		outputs.apply(1, 1500, [0; 32], &[made]).unwrap();
		let spent = spending(&[(1, 200), (3, 400)], vec![paid(600)], 0);
		outputs.apply(2, 0, [0; 32], &[spent]).unwrap();
		let bytes = outputs.to_bytes();
		assert_eq!(bytes.len(), 16 + 72 * 4);
		assert_eq!(
			bytes[..16],
			[6, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]
		);
		let read = Outputs::from_bytes(&bytes).unwrap();
		assert_eq!((read.root(), read.next()), (outputs.root(), 6));
		for position in 0..6 {
			assert_eq!(read.record(position), outputs.record(position));
		}
		assert!(read.record(1).is_none() && read.record(5).is_some());
		// And they go on as the others do.
		let onward = spending(&[(0, 100)], vec![paid(100)], 1);
		let (mut one, mut other) = (outputs.clone(), read);
		one.apply(3, 0, [0; 32], std::slice::from_ref(&onward))
			.unwrap();
		other.apply(3, 0, [0; 32], &[onward]).unwrap();
		assert_eq!(one.root(), other.root());
		// What is no outputs: cut short or with more, a count that is
		// not how many there are, positions out of their order or not
		// before the next, a next position past the last that there
		// is.
		assert!(Outputs::from_bytes(&bytes[..bytes.len() - 1]).is_none());
		assert!(Outputs::from_bytes(&[&bytes[..], &[0]].concat()).is_none());
		assert!(Outputs::from_bytes(&bytes[..15]).is_none());
		let with = |at: usize, byte: u8| {
			let mut other = bytes.clone();
			other[at] = byte;
			Outputs::from_bytes(&other).map(|outputs| outputs.root())
		};
		assert!(with(8, 3).is_none() && with(8, 5).is_none());
		assert!(with(16, 2).is_none());
		assert!(with(16 + 72, 0).is_none());
		assert!(with(0, 5).is_none());
		assert!(with(6, 1).is_none());
		// Another output is other outputs, of another root.
		assert_ne!(with(16 + 30, 0xff), Some(outputs.root()));
		assert!(with(16 + 30, 0xff).is_some());
	}
}
