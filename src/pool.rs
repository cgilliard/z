//! The transactions that a node has and that are in no block yet: from
//! which a miner fills the blocks that it makes.
//!
//! A transaction is taken into the pool if it would hold in the next
//! block, by the outputs as they are: it is signed, what it spends is
//! there and was made in a block before, it makes no more than it
//! spends, and it spends nothing that a transaction of the pool spends
//! already. It spends something: what makes outputs from nothing is
//! the miner's own, and no transaction that is sent.
//!
//! An input under a policy ([`crate::policy`]) is held to its
//! conditions as a block would hold it: so one whose time has not
//! come is not taken, and is to be given again when it has. What such
//! an input shows is not of the transaction's id, and so a pool takes
//! it said in one way only, where there is one ([`Spend::plain`]).
//!
//! What a transaction leaves, its inputs less its outputs, is the
//! miner's to take in the block that holds it ([`fees`]): which a
//! block must, as a block makes all of what it spends and is given.
//!
//! When the chain has another last block, the pool is gone through
//! again ([`Pool::settle`]): what the block spent is spent, and a
//! transaction that would no longer hold is let go.
//!
//! Nothing here reads a clock, a socket or a file.

use crate::body::Body;
use crate::hash::Digest;
use crate::logic::Refused;
use crate::name::{self, Op};
use crate::names::Names;
use crate::outputs::Outputs;
use crate::payment::{MEMO, Output, Transaction};
use crate::policy::Spend;
use std::collections::HashSet;
use std::sync::Arc;

/// The most transactions that the pool holds.
pub const MOST: usize = 4096;

/// Why a transaction is not taken into the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwanted {
	/// It is in the pool already.
	Known,
	/// It spends nothing.
	NoInput,
	/// It spends what a transaction of the pool spends.
	Spent,
	/// An input of it under a policy says a state that no condition
	/// reads.
	Loose,
	/// It reveals or updates a name that a transaction of the pool
	/// does.
	Named,
	/// The pool holds as many as it may.
	Full,
	/// It would not hold in a block: by this rule.
	Refused(Refused),
}

/// The pool.
#[derive(Default)]
pub struct Pool {
	/// The transactions, in the order that they came, each with its
	/// id. (Each is held so that a copy of them all is of no more
	/// than where they are: [`Pool::all`].)
	held: Vec<(Digest, Arc<Transaction>)>,
	/// The positions that they spend, by an input or by an operation
	/// on names.
	spent: HashSet<u64>,
	/// The places of the names that they reveal or update.
	named: HashSet<u128>,
}

/// What `transactions` leave between them: their inputs less their
/// outputs, which the block that holds them is to pay out besides what
/// it is given.
pub fn fees(transactions: &[Transaction]) -> u64 {
	transactions.iter().map(Transaction::fee).sum()
}

/// Whether `transaction` would hold in a block of the height `height`,
/// by itself, when the outputs before that block are `outputs`: as
/// such a block is applied, with what the transaction leaves paid out
/// beside it. This is the long part of taking a transaction, its
/// signatures being checked by it: and can be done before the pool is
/// had ([`Pool::take_checked`]).
pub fn holds(
	transaction: &Transaction,
	state: (&Outputs, &Names),
	height: u32,
) -> Result<(), Refused> {
	holds_as(transaction, state, height, false)
}

/// The same: with the signatures taken for checked, if `signed` is
/// set. They are of the transaction alone, and nothing of the chain:
/// a transaction that the pool holds was found to be signed when it
/// was taken, and is so still, whatever blocks have come since.
fn holds_as(
	transaction: &Transaction,
	(outputs, names): (&Outputs, &Names),
	height: u32,
	signed: bool,
) -> Result<(), Refused> {
	let left = Transaction {
		inputs: Vec::new(),
		outputs: vec![Output {
			key: [0; 32],
			amount: transaction.fee(),
			memo: [0; MEMO],
		}],
		operations: Vec::new(),
		..Transaction::default()
	};
	let mut block = vec![transaction.clone()];
	block.extend(Some(left).filter(|left| left.outputs[0].amount > 0));
	// Whether it holds is all that is wanted: the tree of the
	// outputs, which a block's being applied goes through, is left.
	outputs.tried(names, height, 0, &block, signed)
}

/// The positions that `transaction` spends ([`Transaction::spends`]).
fn spends(transaction: &Transaction) -> impl Iterator<Item = u64> + '_ {
	transaction.spends()
}

/// The places of the names that `transaction` reveals or updates.
fn names_of(transaction: &Transaction) -> impl Iterator<Item = u128> + '_ {
	let put = |operation: &Op| match operation {
		Op::Reveal { record, .. } | Op::Update { record, .. } => Some(record.name.place()),
		_ => None,
	};
	transaction.operations.iter().filter_map(put)
}

/// How many commits `transaction` has, and how many reveals.
fn counted(transaction: &Transaction) -> (u32, u32) {
	let count = |of: fn(&Op) -> bool| transaction.operations.iter().filter(|op| of(op)).count();
	let commits = count(|operation| matches!(operation, Op::Commit { .. }));
	let reveals = count(|operation| matches!(operation, Op::Reveal { .. }));
	(commits as u32, reveals as u32)
}

impl Pool {
	pub fn new() -> Self {
		Self::default()
	}

	/// How many transactions the pool holds.
	pub fn len(&self) -> usize {
		self.held.len()
	}

	pub fn is_empty(&self) -> bool {
		self.held.is_empty()
	}

	/// The transaction of the id `id`, if the pool holds it.
	pub fn get(&self, id: &Digest) -> Option<&Transaction> {
		self.held
			.iter()
			.find(|(held, _)| held == id)
			.map(|(_, transaction)| &**transaction)
	}

	/// The ids of the transactions, in the order that they came: the
	/// first `most` of them.
	pub fn ids(&self, most: usize) -> Vec<Digest> {
		self.held.iter().take(most).map(|(id, _)| *id).collect()
	}

	/// Takes `transaction`, if it would hold in a block of the height
	/// `height`, when the outputs before that block are `outputs`: its
	/// id is given.
	pub fn take(
		&mut self,
		transaction: Transaction,
		state: (&Outputs, &Names),
		height: u32,
	) -> Result<Digest, Unwanted> {
		self.take_held(Arc::new(transaction), state, height)
	}

	/// Takes `transaction`, which whoever gives it has found to hold
	/// in the next block, as the outputs are ([`holds`]): it is held
	/// here only to what the pool has.
	pub fn take_checked(&mut self, transaction: Transaction) -> Result<Digest, Unwanted> {
		self.take_as(Arc::new(transaction), None, true)
	}

	/// The same, of a transaction as the pool holds one.
	fn take_held(
		&mut self,
		transaction: Arc<Transaction>,
		state: (&Outputs, &Names),
		height: u32,
	) -> Result<Digest, Unwanted> {
		self.take_as(transaction, Some((state, height)), false)
	}

	/// The same, of one that the pool held before, and so found to
	/// be signed: its signatures are not checked again.
	fn take_again(
		&mut self,
		transaction: Arc<Transaction>,
		state: (&Outputs, &Names),
		height: u32,
	) -> Result<Digest, Unwanted> {
		self.take_as(transaction, Some((state, height)), true)
	}

	/// Takes `transaction`: held to the rules of a block of a height,
	/// with the outputs before it, if those are given; and with its
	/// signatures taken for checked, if `signed` is set.
	fn take_as(
		&mut self,
		transaction: Arc<Transaction>,
		held_to: Option<((&Outputs, &Names), u32)>,
		signed: bool,
	) -> Result<Digest, Unwanted> {
		if transaction.inputs.is_empty() && transaction.policies.is_empty() {
			return Err(Unwanted::NoInput);
		}
		if !transaction.policies.iter().all(Spend::plain) {
			return Err(Unwanted::Loose);
		}
		let id = transaction.id();
		if self.get(&id).is_some() {
			return Err(Unwanted::Known);
		}
		if spends(&transaction).any(|position| self.spent.contains(&position)) {
			return Err(Unwanted::Spent);
		}
		if names_of(&transaction).any(|place| self.named.contains(&place)) {
			return Err(Unwanted::Named);
		}
		if self.held.len() >= MOST {
			return Err(Unwanted::Full);
		}
		if let Some((state, height)) = held_to {
			holds_as(&transaction, state, height, signed).map_err(Unwanted::Refused)?;
		}
		self.spent.extend(spends(&transaction));
		self.named.extend(names_of(&transaction));
		self.held.push((id, transaction));
		Ok(id)
	}

	/// The transactions for a block, in the order that they came: as
	/// many as have no more than `inputs` inputs between them, and are
	/// no more than `bytes` bytes as a block's body. An input under a
	/// policy counts for as many as the keys that sign for it, and for
	/// one if none does: it is the signatures that a proof's time goes
	/// by. The first is taken however many inputs it has, if there is
	/// to be any input: so that a transaction of more inputs than a
	/// miner would have in a block is not left for ever, and is in a
	/// block by itself.
	pub fn chosen(&self, inputs: usize, bytes: usize) -> Vec<Transaction> {
		let (mut chosen, mut spent) = (Vec::new(), 0);
		let mut size = Body::default().len();
		let (mut commits, mut reveals) = (0, 0);
		for (_, transaction) in &self.held {
			// A block has only so many commits of names, and reveals:
			// a transaction that would be one more is passed over, for
			// a later block, and those after it are not kept waiting.
			let more = counted(transaction);
			if commits + more.0 > name::COMMITS || reveals + more.1 > name::REVEALS {
				continue;
			}
			let under = |spend: &Spend| spend.signers().max(1);
			let under: usize = transaction.policies.iter().map(under).sum();
			spent += transaction.inputs.len() + under;
			// As much as it adds to a block's body: what it spends,
			// makes and names, and none of its signatures.
			size += Body::cost(transaction);
			let alone = chosen.is_empty() && inputs > 0;
			if (spent > inputs && !alone) || size > bytes {
				break;
			}
			(commits, reveals) = (commits + more.0, reveals + more.1);
			chosen.push(Transaction::clone(transaction));
		}
		chosen
	}

	/// Goes through the pool again, now that the outputs are `outputs`
	/// and the next block is of the height `height`: a transaction
	/// that would no longer hold is let go. How many were is given.
	/// (Their signatures are not checked again: those are as they
	/// were when the pool took them.)
	pub fn settle(&mut self, state: (&Outputs, &Names), height: u32) -> usize {
		let held = std::mem::take(&mut self.held);
		let before = held.len();
		self.spent.clear();
		self.named.clear();
		for (_, transaction) in held {
			let _ = self.take_again(transaction, state, height);
		}
		before - self.held.len()
	}

	/// The transactions that the pool holds, in the order that they
	/// came: for whoever goes through them with the pool let go
	/// ([`Settled`]).
	pub fn all(&self) -> Vec<Arc<Transaction>> {
		let held = self.held.iter();
		held.map(|(_, transaction)| Arc::clone(transaction))
			.collect()
	}

	/// Has the pool be what going through it came to ([`Settled`]):
	/// with the transactions that it has taken since, if they hold
	/// beside those, now that the outputs are `state` and the next
	/// block is of the height `height`. How many were let go is given.
	pub fn settled(&mut self, settled: Settled, state: (&Outputs, &Names), height: u32) -> usize {
		let Settled { mut pool, of } = settled;
		let held = std::mem::take(&mut self.held);
		let mut all = of.len();
		for (id, transaction) in held {
			if !of.contains(&id) {
				all += 1;
				let _ = pool.take_again(transaction, state, height);
			}
		}
		*self = pool;
		all - self.held.len()
	}
}

/// What going through a pool's transactions came to, done with the
/// pool let go: those of them that hold still, as a pool, and which
/// transactions were gone through.
pub struct Settled {
	pool: Pool,
	of: HashSet<Digest>,
}

impl Settled {
	/// Goes through `all`, which a pool held ([`Pool::all`]), now
	/// that the outputs are `state` and the next block is of the
	/// height `height`: as [`Pool::settle`] does, but of a copy.
	pub fn of(all: Vec<Arc<Transaction>>, state: (&Outputs, &Names), height: u32) -> Self {
		let mut settled = Self {
			pool: Pool::new(),
			of: HashSet::new(),
		};
		for transaction in all {
			settled.of.insert(transaction.id());
			let _ = settled.pool.take_again(transaction, state, height);
		}
		settled
	}
}

#[cfg(test)]
mod test {
	use crate::body::{self, Body};
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::Names;
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::pool::{MOST, Pool, Settled, Unwanted, fees};
	use crate::signature::Secret;
	use std::sync::OnceLock;

	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 3))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// A transaction that spends the outputs of the tests' key at
	/// `spent`, each a position and an amount, and makes `outputs`:
	/// signed by the leaf `leaf`.
	fn spending(spent: &[(u64, u64)], outputs: Vec<Output>, leaf: u32) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|(position, amount)| (commitment(&public.hash(), *amount), *position))
			.collect();
		let id = Transaction::id_of(&named, &outputs);
		let input = |(position, amount): &(u64, u64)| Input {
			key: public,
			amount: *amount,
			position: *position,
			signature: key().sign(leaf, &id),
		};
		Transaction {
			inputs: spent.iter().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// Outputs after one block, which made four of 100 each, at the
	/// positions from nothing on.
	fn outputs() -> Outputs {
		let mut outputs = Outputs::new();
		let made = Transaction {
			inputs: Vec::new(),
			outputs: (0..4).map(|memo| paid(100, memo)).collect(),
			operations: Vec::new(),
			..Transaction::default()
		};
		outputs.apply(1, 400, [0; 32], &[made]).unwrap();
		outputs
	}

	#[test]
	fn pool_takes() {
		// A transaction that would hold in the next block is taken:
		// one that leaves something, and one that leaves nothing.
		let outputs = outputs();
		let mut pool = Pool::new();
		assert!(pool.is_empty());
		let first = spending(&[(0, 100)], vec![paid(60, 9), paid(30, 9)], 0);
		let second = spending(&[(1, 100), (2, 100)], vec![paid(200, 9)], 1);
		let id = pool
			.take(first.clone(), (&outputs, &Names::new()), 2)
			.unwrap();
		assert_eq!(id, first.id());
		assert_eq!(
			pool.take(second.clone(), (&outputs, &Names::new()), 2),
			Ok(second.id())
		);
		assert_eq!((pool.len(), pool.is_empty()), (2, false));
		assert_eq!(pool.get(&id), Some(&first));
		assert_eq!(pool.get(&[9; 32]), None);
		assert_eq!(pool.ids(8), [first.id(), second.id()]);
		assert_eq!(pool.ids(1), [first.id()]);
		// What they leave between them is the block's to pay out.
		assert_eq!((first.fee(), second.fee()), (10, 0));
		assert_eq!(fees(&[first.clone(), second.clone()]), 10);
		assert_eq!(fees(&[]), 0);
		// For a block: in the order that they came, as far as there is
		// room for their inputs, and for their bytes.
		assert_eq!(pool.chosen(8, body::MOST), [first.clone(), second.clone()]);
		assert_eq!(pool.chosen(3, body::MOST), [first.clone(), second.clone()]);
		assert_eq!(pool.chosen(2, body::MOST), std::slice::from_ref(&first));
		assert!(pool.chosen(0, body::MOST).is_empty());
		// The first is taken though it has more inputs than that, and
		// is then alone: but not where there is to be none.
		let mut other = Pool::new();
		other
			.take(second.clone(), (&outputs, &Names::new()), 2)
			.unwrap();
		other
			.take(first.clone(), (&outputs, &Names::new()), 2)
			.unwrap();
		assert_eq!(other.chosen(1, body::MOST), std::slice::from_ref(&second));
		assert_eq!(other.chosen(2, body::MOST), std::slice::from_ref(&second));
		assert_eq!(other.chosen(3, body::MOST).len(), 2);
		assert!(other.chosen(0, body::MOST).is_empty());
		let size = Body::of(std::slice::from_ref(&first)).len();
		assert_eq!(pool.chosen(8, size), std::slice::from_ref(&first));
		assert!(pool.chosen(8, size - 1).is_empty());
		// A block of them holds, with what they leave paid out.
		let mut block = pool.chosen(8, body::MOST);
		block.push(Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(10 + 50, 7)],
			operations: Vec::new(),
			..Transaction::default()
		});
		assert!(outputs.clone().apply(2, 50, [0; 32], &block).is_ok());
	}

	#[test]
	fn pool_refuses() {
		// What is not taken, and why.
		let outputs = outputs();
		let mut pool = Pool::new();
		let first = spending(&[(0, 100)], vec![paid(90, 9)], 0);
		pool.take(first.clone(), (&outputs, &Names::new()), 2)
			.unwrap();
		let refused = |pool: &mut Pool, transaction: Transaction| {
			let before = pool.len();
			let refused = pool
				.take(transaction, (&outputs, &Names::new()), 2)
				.unwrap_err();
			assert_eq!(pool.len(), before);
			refused
		};
		// One that the pool has; one that spends what another of the
		// pool spends; one that spends nothing.
		assert_eq!(refused(&mut pool, first.clone()), Unwanted::Known);
		let again = spending(&[(0, 100), (1, 100)], vec![paid(200, 9)], 1);
		assert_eq!(refused(&mut pool, again), Unwanted::Spent);
		let from_nothing = Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(5, 9)],
			operations: Vec::new(),
			..Transaction::default()
		};
		assert_eq!(refused(&mut pool, from_nothing), Unwanted::NoInput);
		// One that would not hold in a block: it makes more than it
		// spends, spends what is not there, or of another amount, or
		// twice; makes an output of nothing; or is not signed.
		let more = spending(&[(1, 100)], vec![paid(101, 9)], 1);
		assert_eq!(
			refused(&mut pool, more),
			Unwanted::Refused(Refused::Amounts)
		);
		let absent = spending(&[(9, 100)], vec![paid(100, 9)], 1);
		assert_eq!(
			refused(&mut pool, absent),
			Unwanted::Refused(Refused::NotThere)
		);
		let other = spending(&[(1, 99)], vec![paid(99, 9)], 1);
		assert_eq!(
			refused(&mut pool, other),
			Unwanted::Refused(Refused::NotThere)
		);
		let twice = spending(&[(1, 100), (1, 100)], vec![paid(200, 9)], 1);
		assert_eq!(
			refused(&mut pool, twice),
			Unwanted::Refused(Refused::NotThere)
		);
		let nothing = spending(&[(1, 100)], vec![paid(0, 9)], 1);
		assert_eq!(
			refused(&mut pool, nothing),
			Unwanted::Refused(Refused::NoAmount)
		);
		let mut unsigned = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		unsigned.outputs[0].memo[0] ^= 1;
		assert_eq!(
			refused(&mut pool, unsigned),
			Unwanted::Refused(Refused::Unsigned)
		);
		// One that spends what the very next block could not: an
		// output of that block's own height.
		let fresh = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		assert_eq!(
			pool.take(fresh.clone(), (&outputs, &Names::new()), 1),
			Err(Unwanted::Refused(Refused::TooNew))
		);
		assert_eq!(
			pool.take(fresh, (&outputs, &Names::new()), 2).map(|_| ()),
			Ok(())
		);
		// And when it holds as many as it may, no more.
		pool.held.resize(MOST, pool.held[0].clone());
		let late = spending(&[(2, 100)], vec![paid(100, 9)], 2);
		assert_eq!(
			pool.take(late, (&outputs, &Names::new()), 2),
			Err(Unwanted::Full)
		);
	}

	#[test]
	fn pool_settles() {
		// When a block is applied, what it spent is spent: its own
		// transactions are let go, and so is one that spends what one
		// of them spent. The rest stay, and what was let go is free to
		// be spent no longer.
		let mut outputs = outputs();
		let mut pool = Pool::new();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		let third = spending(&[(2, 100)], vec![paid(100, 9)], 2);
		for transaction in [&first, &second, &third] {
			pool.take(transaction.clone(), (&outputs, &Names::new()), 2)
				.unwrap();
		}
		assert_eq!(pool.settle((&outputs, &Names::new()), 2), 0);
		// A block with the first, and with another transaction that
		// spends what the second does.
		let other = spending(&[(1, 100)], vec![paid(50, 8), paid(50, 8)], 3);
		outputs
			.apply(2, 0, [0; 32], &[first.clone(), other])
			.unwrap();
		assert_eq!(pool.settle((&outputs, &Names::new()), 3), 2);
		assert_eq!((pool.len(), pool.get(&third.id())), (1, Some(&third)));
		assert_eq!(pool.spent.len(), 1);
		// What the block made can be spent in a block after it.
		let onward = spending(&[(4, 100)], vec![paid(100, 7)], 4);
		assert_eq!(
			pool.take(onward.clone(), (&outputs, &Names::new()), 3),
			Ok(onward.id())
		);
	}

	#[test]
	fn pool_settled_apart() {
		// The pool gone through with the pool let go: by a copy of
		// what it held, which comes to what going through the pool
		// itself does. What the pool took meanwhile is taken too, if
		// it holds beside the rest.
		let mut outputs = outputs();
		let none = Names::new();
		let mut pool = Pool::new();
		let first = spending(&[(0, 100)], vec![paid(100, 9)], 0);
		let second = spending(&[(1, 100)], vec![paid(100, 9)], 1);
		let third = spending(&[(2, 100)], vec![paid(100, 9)], 2);
		for transaction in [&first, &second, &third] {
			pool.take(transaction.clone(), (&outputs, &none), 2)
				.unwrap();
		}
		// A copy of all of them is of where they are, and no more.
		let all = pool.all();
		assert_eq!(all.len(), 3);
		assert!(std::ptr::eq(&*all[2], pool.get(&third.id()).unwrap()));
		// The block: with the first, and with another transaction
		// that spends what the second does.
		let other = spending(&[(1, 100)], vec![paid(50, 8), paid(50, 8)], 3);
		outputs
			.apply(2, 0, [0; 32], &[first.clone(), other])
			.unwrap();
		let settled = Settled::of(all, (&outputs, &none), 3);
		// Meanwhile the pool takes one that spends what the block
		// made, and one that spends what the third does.
		let onward = spending(&[(4, 100)], vec![paid(100, 7)], 4);
		pool.take(onward.clone(), (&outputs, &none), 3).unwrap();
		assert_eq!(pool.len(), 4);
		assert_eq!(pool.settled(settled, (&outputs, &none), 3), 2);
		assert_eq!(pool.ids(8), [third.id(), onward.id()]);
		assert_eq!(pool.spent.len(), 2);
		// As going through the pool itself comes to.
		let mut same = Pool::new();
		for transaction in [&third, &onward] {
			same.take(transaction.clone(), (&outputs, &none), 3)
				.unwrap();
		}
		assert_eq!((pool.ids(8), &pool.spent), (same.ids(8), &same.spent));
		// One that was taken meanwhile and does not hold beside what
		// is left is let go.
		let all = pool.all();
		let settled = Settled::of(all, (&outputs, &none), 3);
		let mut late = Pool::new();
		let clash = spending(&[(2, 100)], vec![paid(60, 5), paid(40, 5)], 5);
		late.take(clash, (&outputs, &none), 3).unwrap();
		assert_eq!(late.settled(settled, (&outputs, &none), 3), 1);
		assert_eq!(late.ids(8), [third.id(), onward.id()]);
	}

	/// A transaction that spends the output of 100 at `position`,
	/// makes one of 90, and has the operations `operations`.
	fn naming(position: u64, operations: Vec<Op>) -> Transaction {
		let public = key().public();
		let outputs = vec![paid(90, position as u8)];
		let spent = [(commitment(&public.hash(), 100), position)];
		let id = Transaction::id_with(&spent, &outputs, &operations);
		Transaction {
			inputs: vec![Input {
				key: public,
				amount: 100,
				position,
				signature: key().sign(position as u32 % 8, &id),
			}],
			outputs,
			operations,
			..Transaction::default()
		}
	}

	#[test]
	fn pool_named() {
		// Transactions with operations on names: taken if they would
		// hold in the next block, with the names as they are; not two
		// of one name; and into a block, no more than a block may
		// have of each.
		let record = |name: &str, owner: u8| Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: [4; 32],
		};
		let (alice, bob) = (record("alice", 1), record("bob", 2));
		let commit = |record: &Record, salt: u8| Op::Commit {
			commit: record.commit(&[salt; 32]),
			memo: [salt; 20],
		};
		// The chain: four outputs of 100, and then seven commitments,
		// a block each: two of them to one name.
		let (mut outputs, mut names) = (outputs(), Names::new());
		let committed = [
			(alice, 1),
			(alice, 2),
			(bob, 3),
			(record("carol", 3), 4),
			(record("dave", 4), 5),
			(record("erin", 5), 6),
			(record("frank", 6), 7),
		];
		for (at, (record, salt)) in committed.iter().enumerate() {
			let made = Transaction {
				inputs: Vec::new(),
				outputs: vec![paid(7, 0)],
				operations: vec![commit(record, *salt)],
				..Transaction::default()
			};
			let height = at as u32 + 2;
			outputs
				.apply_with(&mut names, height, 7, [0; 32], &[made])
				.unwrap();
		}
		// Each commitment is the second output of its block.
		let reveal = |at: usize| Op::Reveal {
			record: committed[at].0,
			salt: [committed[at].1; 32],
			position: 5 + 2 * at as u64,
		};
		let state = (&outputs, &names);
		let mut pool = Pool::new();
		let first = naming(0, vec![reveal(0)]);
		assert_eq!(pool.take(first.clone(), state, 9), Ok(first.id()));
		// Not the other commitment to that name, which would not hold
		// after the first: nor the same commitment again.
		let other = naming(1, vec![reveal(1)]);
		assert_eq!(pool.take(other, state, 9), Err(Unwanted::Named));
		let again = naming(1, vec![reveal(0)]);
		assert_eq!(pool.take(again, state, 9), Err(Unwanted::Spent));
		// One that the names refuse is refused: a reveal in the block
		// of its commitment, here, and a commitment that is not there.
		let early = naming(1, vec![reveal(6)]);
		let refused = Unwanted::Refused(Refused::Window);
		assert_eq!(pool.take(early, state, 8), Err(refused));
		let mut none = reveal(2);
		if let Op::Reveal { position, .. } = &mut none {
			*position = 4;
		}
		let refused = Unwanted::Refused(Refused::NoCommitment);
		assert_eq!(pool.take(naming(1, vec![none]), state, 9), Err(refused));
		// Two commits in one transaction are more than a block has.
		let two = naming(1, vec![commit(&bob, 8), commit(&bob, 9)]);
		let refused = Unwanted::Refused(Refused::Commits);
		assert_eq!(pool.take(two, state, 9), Err(refused));
		// Two transactions with a commit each are both taken: and a
		// block has the first, and a payment that came after both.
		let commits = [
			naming(1, vec![commit(&bob, 8)]),
			naming(2, vec![commit(&bob, 9)]),
		];
		for transaction in &commits {
			assert_eq!(
				pool.take(transaction.clone(), state, 9),
				Ok(transaction.id())
			);
		}
		let payment = naming(3, Vec::new());
		pool.take(payment.clone(), state, 9).unwrap();
		let chosen = pool.chosen(8, body::MOST);
		assert_eq!(chosen, [first.clone(), commits[0].clone(), payment.clone()]);
		let mut block = chosen;
		block.push(Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(30, 0)],
			operations: Vec::new(),
			..Transaction::default()
		});
		let (mut after, mut named) = (outputs.clone(), names.clone());
		after.apply_with(&mut named, 9, 0, [0; 32], &block).unwrap();
		// After that block, the pool has what was left: the other
		// commit, which the next block has.
		assert_eq!(pool.settle((&after, &named), 10), 3);
		assert_eq!(pool.chosen(8, body::MOST), [commits[1].clone()]);
		// And the other commitment to the name that was revealed is
		// not taken: the name is taken.
		let refused = Unwanted::Refused(Refused::Taken);
		let other = naming(2, vec![reveal(1)]);
		assert_eq!(
			pool.take(other.clone(), (&after, &named), 10),
			Err(Unwanted::Spent)
		);
		assert_eq!(Pool::new().take(other, (&after, &named), 10), Err(refused));
		// A block has five reveals: of six in a pool, the first five.
		let (mut outputs, mut names) = (outputs.clone(), names.clone());
		let more = Transaction {
			inputs: Vec::new(),
			outputs: (0..4).map(|memo| paid(100, memo)).collect(),
			operations: Vec::new(),
			..Transaction::default()
		};
		outputs
			.apply_with(&mut names, 9, 400, [0; 32], &[more])
			.unwrap();
		let mut pool = Pool::new();
		let reveals: Vec<Transaction> = [(0, 0), (1, 2), (2, 3), (3, 4), (19, 5), (20, 6)]
			.iter()
			.map(|(spent, at)| naming(*spent, vec![reveal(*at)]))
			.collect();
		for transaction in &reveals {
			let taken = pool.take(transaction.clone(), (&outputs, &names), 10);
			assert_eq!(taken, Ok(transaction.id()));
		}
		assert_eq!(pool.chosen(8, body::MOST), reveals[..5]);
	}

	#[test]
	fn pool_policies() {
		// Transactions with inputs under policies: taken if the
		// conditions would hold in the next block, and not two that
		// spend one output.
		let owner = key().public().hash();
		let signed = Policy(vec![vec![Condition::Signed {
			by: 1,
			keys: vec![owner],
		}]]);
		let locked = Policy(vec![vec![
			Condition::After(5),
			Condition::Lock(policy::lock(&[9; 32])),
		]]);
		let under = |policy: &Policy| Output {
			key: policy.root(),
			amount: 100,
			memo: [1; 20],
		};
		let made = Transaction {
			outputs: vec![under(&signed), under(&locked), under(&locked)],
			..Transaction::default()
		};
		let (mut outputs, names) = (Outputs::new(), Names::new());
		outputs.apply(1, 300, [0; 32], &[made]).unwrap();
		// A transaction that spends the output at `position` under
		// `policy`, makes one of `makes`, and shows what `shown`
		// gives for its id.
		type Showing<'a> = &'a dyn Fn(&[u8; 32]) -> Vec<Shown>;
		let spending = |policy: &Policy, position: u64, makes: u64, shown: Showing| {
			let mut transaction = Transaction {
				outputs: vec![paid(makes, position as u8)],
				policies: vec![Spend::of(policy, 0, 100, position).unwrap()],
				..Transaction::default()
			};
			transaction.policies[0].shown = shown(&transaction.id());
			transaction
		};
		let by_key = |id: &[u8; 32]| {
			let signer = Some((key().public(), key().sign(0, id)));
			vec![Shown::Signers(vec![signer])]
		};
		let opened = |_: &[u8; 32]| vec![Shown::Nothing, Shown::Opened([9; 32])];
		let state = (&outputs, &names);
		let mut pool = Pool::new();
		// One that its key signed: it spends something, though by no
		// input of a key, and leaves what it does not make.
		let first = spending(&signed, 0, 90, &by_key);
		assert_eq!(pool.take(first.clone(), state, 2), Ok(first.id()));
		assert_eq!(fees(&pool.chosen(8, body::MOST)), 10);
		assert_eq!(pool.take(first.clone(), state, 2), Err(Unwanted::Known));
		let again = spending(&signed, 0, 80, &by_key);
		assert_eq!(pool.take(again, state, 2), Err(Unwanted::Spent));
		// One whose signer signed something else.
		let forged = |_: &[u8; 32]| {
			let signer = Some((key().public(), key().sign(1, &[5; 32])));
			vec![Shown::Signers(vec![signer])]
		};
		let unsigned = spending(&signed, 0, 70, &forged);
		let refused = Unwanted::Refused(Refused::Unsigned);
		assert_eq!(Pool::new().take(unsigned, state, 2), Err(refused));
		// One whose time has not come is not taken: and is, when the
		// next block is of that height.
		let second = spending(&locked, 1, 100, &opened);
		let refused = Unwanted::Refused(Refused::Locked);
		assert_eq!(pool.take(second.clone(), state, 4), Err(refused));
		assert_eq!(pool.take(second.clone(), state, 5), Ok(second.id()));
		// One whose lock is not opened: and one that says a state
		// which nothing reads, though a block would have it.
		let closed = |_: &[u8; 32]| vec![Shown::Nothing, Shown::Opened([8; 32])];
		let refused = Unwanted::Refused(Refused::Closed);
		assert_eq!(
			pool.take(spending(&locked, 2, 100, &closed), state, 5),
			Err(refused)
		);
		let mut loose = spending(&locked, 2, 100, &opened);
		loose.policies[0].state = 3;
		assert_eq!(loose.id(), spending(&locked, 2, 100, &opened).id());
		let mut after = outputs.clone();
		let block = std::slice::from_ref(&loose);
		assert!(after.apply(5, 0, [0; 32], block).is_ok());
		assert_eq!(pool.take(loose, state, 5), Err(Unwanted::Loose));
		// For a block, an input under a policy counts for the keys
		// that sign for it, and for one if none does.
		assert_eq!(pool.chosen(1, body::MOST), std::slice::from_ref(&first));
		assert_eq!(pool.chosen(2, body::MOST), [first.clone(), second.clone()]);
		// After a block that has the first, the pool has the other.
		let block = [
			first,
			Transaction {
				outputs: vec![paid(10, 0)],
				..Transaction::default()
			},
		];
		let mut after = outputs.clone();
		after.apply(5, 0, [0; 32], &block).unwrap();
		assert_eq!(pool.settle((&after, &names), 6), 1);
		assert_eq!(pool.chosen(8, body::MOST), [second]);
	}
}
