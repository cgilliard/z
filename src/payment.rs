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
//!
//! A transaction may have operations on names after its outputs
//! ([`crate::name`]). The id takes each in, so the keys of the inputs
//! sign them too, and what the inputs leave pays for them.
//!
//! And it may have inputs under policies ([`crate::policy`]), after
//! its other inputs: each spends an output that was paid to a
//! policy's root, by showing a leaf of the policy and meeting its
//! conditions. The id takes such an input in as it does any other, by
//! the commitment of what it spends and its position: what is shown
//! is not of the id, as a signature is not. The id's head says how
//! many of the outputs, from the first, the policies are held to.

use crate::hash::{Digest, Domain, hash_in, hash_numbered};
use crate::name::Op;
use crate::policy::{self, Spend};
use crate::signature::{Public, Signature};

/// How many bytes of an output are its payer's to fill.
pub const MEMO: usize = 20;

/// An output, as the transaction that makes it has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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

/// An id so far, with an operation on names taken in: of the kind
/// `what`, numbered by `position`, and with the hash `of`, which are
/// the operation's to say ([`Op::taken_in`]).
pub fn with_operation(so_far: &Digest, what: u32, position: u64, of: &Digest) -> Digest {
	let numbers = [what, position as u32, (position >> 32) as u32];
	hash_numbered(Domain::Operation, numbers, &[so_far, of])
}

/// A transaction: of payments, and of operations on names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transaction {
	pub inputs: Vec<Input>,
	pub outputs: Vec<Output>,
	pub operations: Vec<Op>,
	/// The inputs that are under policies, which come after the
	/// others: and how many of the outputs, from the first, those
	/// policies are held to.
	pub policies: Vec<Spend>,
	pub covered: u32,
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

	/// The same, of a transaction that has the operations
	/// `operations` after its outputs.
	pub fn id_with(spent: &[(Digest, u64)], outputs: &[Output], operations: &[Op]) -> Digest {
		Self::id_under(spent, 0, outputs, 0, operations)
	}

	/// The same, of a transaction whose last `policies` inputs are
	/// under policies, which are held to its first `covered` outputs.
	pub fn id_under(
		spent: &[(Digest, u64)],
		policies: u32,
		outputs: &[Output],
		covered: u32,
		operations: &[Op],
	) -> Digest {
		let counts = [spent.len(), outputs.len(), operations.len()].map(|count| count as u32);
		let mut id = head(counts[0], policies, counts[1], counts[2], covered);
		for (commitment, position) in spent {
			id = with_input(&id, commitment, *position);
		}
		for output in outputs {
			id = with_output(&id, &output.item());
		}
		for operation in operations {
			let (what, position, of) = operation.taken_in();
			id = with_operation(&id, what, position, &of);
		}
		id
	}

	/// The id.
	pub fn id(&self) -> Digest {
		let by_key = (self.inputs.iter()).map(|input| (input.commitment(), input.position));
		let under = (self.policies.iter()).map(|spend| (spend.commitment(), spend.position));
		let spent: Vec<(Digest, u64)> = by_key.chain(under).collect();
		let policies = self.policies.len() as u32;
		Self::id_under(
			&spent,
			policies,
			&self.outputs,
			self.covered,
			&self.operations,
		)
	}

	/// The positions of the outputs that it takes out of the tree, in
	/// the order that it takes them: by its inputs, by those under
	/// policies, and by its operations on names that take one.
	pub fn spends(&self) -> impl Iterator<Item = u64> + '_ {
		let by_key = self.inputs.iter().map(|input| input.position);
		let under = self.policies.iter().map(|spend| spend.position);
		let operations = self.operations.iter().filter_map(Op::takes);
		by_key.chain(under).chain(operations)
	}

	/// The hash of the outputs that the policies are held to
	/// ([`policy::cover`]): nothing, if there are none, and of all the
	/// outputs, if more are said to be covered than there are, which
	/// no block has.
	pub fn cover(&self) -> Digest {
		let covered = (self.covered as usize).min(self.outputs.len());
		policy::cover(&self.outputs[..covered])
	}

	/// Whether every input has its key's signature of the id, every
	/// operation that is to be signed is ([`Op::signed`]), and every
	/// signature that an input under a policy shows is one
	/// ([`Spend::signed`]).
	pub fn signed(&self) -> bool {
		let id = self.id();
		let inputs = self
			.inputs
			.iter()
			.all(|input| input.signature.verify(&input.key, &id));
		let cover = self.cover();
		let policies = self.policies.iter().all(|spend| spend.signed(&id, &cover));
		inputs && policies && self.operations.iter().all(Op::signed)
	}

	/// What the inputs come to more than the outputs: nothing, if they
	/// come to less.
	pub fn fee(&self) -> u64 {
		let by_key = self.inputs.iter().map(|input| u128::from(input.amount));
		let under = self.policies.iter().map(|spend| u128::from(spend.amount));
		let spent: u128 = by_key.chain(under).sum();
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
	use crate::name::{Name, Op, Record};
	use crate::payment::{
		Input, Output, Transaction, commitment, head, item, leaf, with_input, with_operation,
		with_output,
	};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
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
			operations: Vec::new(),
			..Transaction::default()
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
			operations: Vec::new(),
			..Transaction::default()
		};
		assert!(reward.signed());
		assert_eq!(reward.fee(), 0);
	}

	#[test]
	fn payment_operations() {
		// A transaction's id takes in its operations on names, after
		// its outputs: so its inputs' keys sign them.
		let secret = Secret::new(&[5; 32], 2);
		let record = Record {
			name: Name::new("alice").unwrap(),
			owner: [1; 32],
			value: [2; 32],
			memo: crate::name::unnumbered([3; 32]),
		};
		let commit = Op::Commit {
			commit: record.commit(&[9; 32]),
			memo: [4; 20],
		};
		let reveal = Op::Reveal {
			record,
			salt: [9; 32],
			position: 7,
		};
		let update = |signed: &Record| Op::Update {
			record,
			was: [8; 32],
			key: secret.public(),
			signature: secret.sign(1, &signed.to_sign(&[8; 32])),
		};
		let sweep = Op::Sweep { position: 8 };
		let outputs = vec![output(1)];
		let spent = [(commitment(&secret.public().hash(), 5000), 3u64)];
		let made = |operations: Vec<Op>| {
			let id = Transaction::id_with(&spent, &outputs, &operations);
			Transaction {
				inputs: vec![Input {
					key: secret.public(),
					amount: 5000,
					position: 3,
					signature: secret.sign(0, &id),
				}],
				outputs: outputs.clone(),
				operations,
				..Transaction::default()
			}
		};
		let all = vec![
			commit.clone(),
			reveal.clone(),
			update(&record),
			sweep.clone(),
		];
		let transaction = made(all.clone());
		// The head counts them: and each is taken in, in its place.
		let mut id = head(1, 0, 1, 4, 0);
		id = with_input(&id, &spent[0].0, 3);
		id = with_output(&id, &outputs[0].item());
		for operation in &all {
			let (what, position, of) = operation.taken_in();
			id = with_operation(&id, what, position, &of);
		}
		assert_eq!(transaction.id(), id);
		assert!(transaction.signed());
		assert_eq!(made(Vec::new()).id(), Transaction::id_of(&spent, &outputs));
		// Without one, with another, or in another order, it is
		// another transaction: which that signature is not of.
		let others = [
			vec![commit.clone(), reveal.clone(), update(&record)],
			vec![
				commit.clone(),
				reveal.clone(),
				update(&record),
				Op::Sweep { position: 9 },
			],
			vec![
				reveal.clone(),
				commit.clone(),
				update(&record),
				sweep.clone(),
			],
			Vec::new(),
		];
		for operations in others {
			let other = made(operations.clone());
			assert_ne!(other.id(), id);
			let mut forged = transaction.clone();
			forged.operations = operations;
			assert!(!forged.signed());
		}
		// An update is to be signed by its own key too: of what the
		// record is to become.
		let other = Record {
			value: [7; 32],
			..record
		};
		let unsigned = made(vec![update(&other)]);
		assert_eq!(unsigned.id(), made(vec![update(&record)]).id());
		assert!(!unsigned.signed() && made(vec![update(&record)]).signed());
		// What it leaves is what its inputs come to more than its
		// outputs: a commit's output is of no amount.
		assert_eq!(transaction.fee(), 5000 - outputs[0].amount);
		// The id is numbered by the kind and the position.
		let of = [1; 32];
		assert_ne!(
			with_operation(&id, 1, 0, &of),
			with_operation(&id, 2, 0, &of)
		);
		assert_ne!(
			with_operation(&id, 4, 8, &of),
			with_operation(&id, 4, 9, &of)
		);
		assert_ne!(
			with_operation(&id, 4, 8, &of),
			with_operation(&id, 4, 8 << 32, &of)
		);
	}

	#[test]
	fn payment_policies() {
		// A transaction with an input under a policy, after one by a
		// key: two keys of three are to sign it.
		let secrets = [1, 2, 3, 4].map(|seed| Secret::new(&[seed; 32], 1));
		let keys: Vec<_> = secrets[..3].iter().map(|key| key.public().hash()).collect();
		let policy = Policy(vec![vec![Condition::Signed { by: 2, keys }]]);
		let outputs = vec![output(1), output(2)];
		let own = secrets[3].public();
		let spent = [
			(commitment(&own.hash(), 3000), 5),
			(commitment(&policy.root(), 4000), 6),
		];
		// The id: the head counts the inputs, how many of them are
		// under policies, and how many outputs are covered; and each
		// input is taken in by the commitment of what it spends.
		let id = Transaction::id_under(&spent, 1, &outputs, 1, &[]);
		let mut by_hand = head(2, 1, 2, 0, 1);
		for (commitment, position) in &spent {
			by_hand = with_input(&by_hand, commitment, *position);
		}
		for output in &outputs {
			by_hand = with_output(&by_hand, &output.item());
		}
		assert_eq!(id, by_hand);
		assert_ne!(id, Transaction::id_under(&spent, 0, &outputs, 1, &[]));
		assert_ne!(id, Transaction::id_under(&spent, 1, &outputs, 0, &[]));
		assert_ne!(id, Transaction::id_under(&spent, 1, &outputs, 2, &[]));
		let signers = |of: &[u8; 32]| {
			let signer = |at: usize| Some((secrets[at].public(), secrets[at].sign(0, of)));
			Shown::Signers(vec![signer(0), None, signer(2)])
		};
		let made = |shown: Shown| Transaction {
			inputs: vec![Input {
				key: own,
				amount: 3000,
				position: 5,
				signature: secrets[3].sign(0, &id),
			}],
			outputs: outputs.clone(),
			policies: vec![Spend {
				shown: vec![shown],
				..Spend::of(&policy, 0, 4000, 6).unwrap()
			}],
			covered: 1,
			..Transaction::default()
		};
		let transaction = made(signers(&id));
		assert_eq!(transaction.id(), id);
		assert!(transaction.signed());
		// What it leaves is of all that it spends: by its key's
		// input, and by the one under the policy.
		assert_eq!(transaction.fee(), 7000 - 1001 - 1002);
		assert_eq!(transaction.spends().collect::<Vec<u64>>(), [5, 6]);
		let sweeping = Transaction {
			operations: vec![Op::Sweep { position: 9 }],
			..transaction.clone()
		};
		assert_eq!(sweeping.spends().collect::<Vec<u64>>(), [5, 6, 9]);
		// The outputs that its policies are held to: the first.
		assert_eq!(transaction.cover(), policy::cover(&outputs[..1]));
		let all = Transaction {
			covered: 9,
			..transaction.clone()
		};
		assert_eq!(all.cover(), policy::cover(&outputs));
		assert_eq!(Transaction::default().cover(), [0; 32]);
		// What is shown is not of the id, as a signature is not: nor
		// is the state. The leaf is, by the policy's root.
		let other = made(signers(&[9; 32]));
		assert_eq!(other.id(), id);
		assert!(!other.signed());
		let mut stated = transaction.clone();
		stated.policies[0].state = 7;
		assert_eq!(stated.id(), id);
		let mut moved = transaction.clone();
		moved.policies[0].index = 1;
		assert_ne!(moved.id(), id);
		// A signature that the key's input lacks leaves it unsigned,
		// whatever the policy's signers did.
		let mut unsigned = transaction;
		unsigned.inputs[0].signature = secrets[3].sign(1, &[9; 32]);
		assert!(!unsigned.signed());
	}
}
