//! Payments: outputs, and the transactions that spend them and make
//! them, as they are outside any proof.
//!
//! # An output
//!
//! An amount, what it is paid to, and twenty bytes that are the
//! payer's to fill and mean nothing to the chain ([`Output`]). What it
//! is paid to is 32 bytes: the hash of a key
//! ([`crate::signature::Public::hash`]), or the root of a policy. Three
//! hashes are made of an output, each for those who have a use for it:
//!
//! - its **commitment**, of what it is paid to and the amount: what an
//!   input names, to say what it spends;
//! - its **item**, of the commitment, the bytes and the amount: what a
//!   transaction's id and a block's body take in;
//! - its **leaf**, of the same and the height of the block that made
//!   it: what the tree of the chain's outputs holds for it, at the
//!   position that it was given.
//!
//! # A transaction
//!
//! Inputs, each of which names an output by its commitment and its
//! position and has a signature by the key that the output was paid
//! to; and outputs. There is no fee among them: what the inputs come
//! to more than the outputs is the fee, and is whoever makes the
//! block's to take, in an output of a transaction of their own with no
//! input. What may be in a block, and in what order, is the logic's
//! ([`crate::logic`]).
//!
//! The **id** is a hash of all of that but the signatures, taken in a
//! part at a time: how many of each thing there are, then each input,
//! then each output. Every input's key signs the id.

use crate::hash::{Digest, Domain, hash_in, hash_numbered};
use crate::signature::{Public, Signature};

/// How many bytes of an output are its payer's to fill.
pub const MEMO: usize = 20;

/// An output, as the transaction that makes it has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Output {
	/// What it is paid to: the hash of a key, or the root of a policy.
	pub key: Digest,
	pub amount: u64,
	pub memo: [u8; MEMO],
}

/// The commitment of an output of `amount` that is paid to `key`.
pub fn commitment(key: &Digest, amount: u64) -> Digest {
	hash_in(Domain::Commitment, &[key, &amount.to_le_bytes()])
}

/// The item of an output: a block of 64 bytes, hashed.
pub fn item(commitment: &Digest, memo: &[u8; MEMO], amount: u64) -> Digest {
	hash_in(
		Domain::Item,
		&[commitment, memo, &amount.to_le_bytes(), &[0; 4]],
	)
}

/// The leaf of an output that was made at the height `made`: a block
/// of 64 bytes, hashed.
pub fn leaf(commitment: &Digest, memo: &[u8; MEMO], amount: u64, made: u32) -> Digest {
	hash_in(
		Domain::Output,
		&[commitment, memo, &amount.to_le_bytes(), &made.to_le_bytes()],
	)
}

impl Output {
	pub fn commitment(&self) -> Digest {
		commitment(&self.key, self.amount)
	}

	pub fn item(&self) -> Digest {
		item(&self.commitment(), &self.memo, self.amount)
	}

	/// Its leaf, if it is made at the height `made`.
	pub fn leaf(&self, made: u32) -> Digest {
		leaf(&self.commitment(), &self.memo, self.amount, made)
	}
}

/// An input: the output that it spends, named by the key that it was
/// paid to, its amount and its position, and that key's signature of
/// the transaction's id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
	pub key: Public,
	pub amount: u64,
	pub position: u64,
	pub signature: Signature,
}

impl Input {
	/// The commitment of the output that it spends.
	pub fn commitment(&self) -> Digest {
		commitment(&self.key.hash(), self.amount)
	}
}

/// What a transaction's id begins from: how many inputs it has, how
/// many of those are under policies, how many outputs, how many
/// operations on names, and how many of its first outputs its policies
/// are held to.
pub fn head(inputs: u32, policies: u32, outputs: u32, operations: u32, covered: u32) -> Digest {
	let counts = [inputs, policies, outputs, operations, covered];
	let bytes: Vec<u8> = counts
		.iter()
		.flat_map(|count| count.to_le_bytes())
		.collect();
	hash_in(Domain::Head, &[&bytes])
}

/// An id so far, with an input taken in: the commitment of what it
/// spends, numbered by the position.
pub fn with_input(so_far: &Digest, commitment: &Digest, position: u64) -> Digest {
	let numbers = [position as u32, (position >> 32) as u32, 0];
	hash_numbered(Domain::Input, numbers, &[so_far, commitment])
}

/// An id so far, with an output taken in: its item.
pub fn with_output(so_far: &Digest, item: &Digest) -> Digest {
	hash_in(Domain::Made, &[so_far, item])
}

/// A transaction of payments.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transaction {
	pub inputs: Vec<Input>,
	pub outputs: Vec<Output>,
}

impl Transaction {
	/// The id of a transaction that spends the outputs of the
	/// commitments and positions `spent`, in that order, and makes
	/// `outputs`: what its inputs are to sign.
	pub fn id_of(spent: &[(Digest, u64)], outputs: &[Output]) -> Digest {
		let mut id = head(spent.len() as u32, 0, outputs.len() as u32, 0, 0);
		for (commitment, position) in spent {
			id = with_input(&id, commitment, *position);
		}
		for output in outputs {
			id = with_output(&id, &output.item());
		}
		id
	}

	/// The id.
	pub fn id(&self) -> Digest {
		let spent: Vec<(Digest, u64)> = self
			.inputs
			.iter()
			.map(|input| (input.commitment(), input.position))
			.collect();
		Self::id_of(&spent, &self.outputs)
	}

	/// Whether every input has its key's signature of the id.
	pub fn signed(&self) -> bool {
		let id = self.id();
		self.inputs
			.iter()
			.all(|input| input.signature.verify(&input.key, &id))
	}

	/// What the inputs come to more than the outputs: nothing, if they
	/// come to less.
	pub fn fee(&self) -> u64 {
		let spent: u128 = self
			.inputs
			.iter()
			.map(|input| u128::from(input.amount))
			.sum();
		let made: u128 = self
			.outputs
			.iter()
			.map(|output| u128::from(output.amount))
			.sum();
		spent.saturating_sub(made) as u64
	}
}

#[cfg(test)]
mod test {
	use crate::payment::{
		Input, Output, Transaction, commitment, head, item, leaf, with_input, with_output,
	};
	use crate::signature::Secret;

	/// An output for the tests.
	fn output(of: u8) -> Output {
		Output {
			key: [of; 32],
			amount: 1000 + u64::from(of),
			memo: [of + 1; 20],
		}
	}

	#[test]
	fn payment_output() {
		// Each of the three hashes of an output is of each part that
		// it is said to be of.
		let made = output(1);
		assert_eq!(made.commitment(), commitment(&[1; 32], 1001));
		assert_ne!(made.commitment(), commitment(&[2; 32], 1001));
		assert_ne!(made.commitment(), commitment(&[1; 32], 1002));
		let (committed, memo) = (made.commitment(), made.memo);
		assert_eq!(made.item(), item(&committed, &memo, 1001));
		assert_ne!(made.item(), item(&committed, &[0; 20], 1001));
		assert_ne!(made.item(), item(&committed, &memo, 1002));
		assert_ne!(made.item(), item(&[0; 32], &memo, 1001));
		assert_eq!(made.leaf(7), leaf(&committed, &memo, 1001, 7));
		assert_ne!(made.leaf(7), made.leaf(8));
		// An item is no leaf, at any height: nor a commitment either.
		assert_ne!(made.item(), made.leaf(0));
		assert_ne!(made.item(), committed);
	}

	#[test]
	fn payment_id() {
		// The id is of how many of each thing there are, of each input
		// in its place, and of each output in its place.
		let spent = [([1; 32], 5u64), ([2; 32], 1 << 40)];
		let outputs = [output(3), output(4)];
		let id = Transaction::id_of(&spent, &outputs);
		let by_hand = {
			let id = head(2, 0, 2, 0, 0);
			let id = with_input(&id, &[1; 32], 5);
			let id = with_input(&id, &[2; 32], 1 << 40);
			let id = with_output(&id, &outputs[0].item());
			with_output(&id, &outputs[1].item())
		};
		assert_eq!(id, by_hand);
		let others = [
			Transaction::id_of(&[spent[1], spent[0]], &outputs),
			Transaction::id_of(&spent, &[outputs[1], outputs[0]]),
			Transaction::id_of(&[([1; 32], 6), spent[1]], &outputs),
			Transaction::id_of(&[spent[0], ([2; 32], 1 << 41)], &outputs),
			Transaction::id_of(&[([3; 32], 5), spent[1]], &outputs),
			Transaction::id_of(&spent[..1], &outputs),
			Transaction::id_of(&spent, &outputs[..1]),
			Transaction::id_of(&spent, &[outputs[0], output(5)]),
		];
		assert!(others.iter().all(|other| *other != id));
		// The counts are each in the head.
		let counts = head(1, 2, 3, 4, 5);
		for other in [
			head(0, 2, 3, 4, 5),
			head(1, 0, 3, 4, 5),
			head(1, 2, 0, 4, 5),
			head(1, 2, 3, 0, 5),
			head(1, 2, 3, 4, 0),
		] {
			assert_ne!(other, counts);
		}
	}

	#[test]
	fn payment_signed() {
		// A transaction whose inputs' keys each signed its id: and one
		// of which something was changed after.
		let secret = Secret::new(&[8; 32], 1);
		let key = secret.public();
		let outputs = vec![output(1), output(2)];
		let spent = [
			(commitment(&key.hash(), 5000), 9u64),
			(commitment(&key.hash(), 70), 12),
		];
		let id = Transaction::id_of(&spent, &outputs);
		let input = |at: usize, amount: u64, position: u64| Input {
			key,
			amount,
			position,
			signature: secret.sign(at as u32, &id),
		};
		let transaction = Transaction {
			inputs: vec![input(0, 5000, 9), input(1, 70, 12)],
			outputs,
		};
		assert_eq!(transaction.id(), id);
		assert!(transaction.signed());
		assert_eq!(transaction.fee(), 5070 - 2003);
		let mut changed = transaction.clone();
		changed.outputs[1].amount += 1;
		assert!(!changed.signed());
		let mut changed = transaction.clone();
		changed.inputs[0].position += 1;
		assert!(!changed.signed());
		// One that makes more than it spends has no fee: and nothing
		// here says that it may not.
		let reward = Transaction {
			inputs: Vec::new(),
			outputs: vec![output(9)],
		};
		assert!(reward.signed());
		assert_eq!(reward.fee(), 0);
	}
}
