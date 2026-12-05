//! The logic of a block: what its transactions are held to, one item
//! after another, as it is outside any proof.
//!
//! # The registers
//!
//! A block's items are gone through in the block's own order: the head
//! of a transaction, its inputs, its outputs, and then the next. What
//! one item leaves for the next is the [`Registers`]: the id that the
//! transaction is said to have, and what its parts have come to so
//! far; how many inputs and outputs are still to come; the next
//! position; what has been spent and made, added up; and the hashes of
//! all that the block spends and makes, each of which takes in one
//! thing at a time. Each kind of item is a step from registers to
//! registers ([`Registers::head`], [`Registers::input`],
//! [`Registers::output`]), which is refused where the rules do not
//! allow it. In a proof each kind is a table, and a step is a row.
//!
//! # The rules
//!
//! - A transaction's head says how many of each thing it has, and what
//!   its id is to be. A head comes only when the transaction before is
//!   whole: nothing of it still to come, and its parts come to the id
//!   that its head said.
//! - Inputs come before outputs.
//! - An input spends an output that was made in a block before this
//!   one: the height that the output's leaf has is less than the
//!   block's. So an output is never spent in the block that makes it.
//! - An output has an amount, and takes the next position.
//!
//! That an input's key signed the id is not looked at here: an input
//! says which key's hash it is of, and whoever runs the steps finds
//! the signature ([`crate::payment::Transaction::signed`]), as a proof
//! looks it up among what is known to be signed. Nor is the tree of
//! outputs at hand here. What an input takes out of it and an output
//! puts into it are taken into a hash ([`to_tree`]), which whoever
//! keeps the tree makes too, of what they do to it
//! ([`crate::outputs`]): the two are to be the same.

use crate::hash::{Digest, Domain, hash_in, hash_numbered};
use crate::payment::{self, MEMO, Output};

/// How many positions there are for outputs: `2^41`.
pub const CAPACITY: u64 = 1 << 41;

/// What is done to the tree of outputs: a leaf taken out, or put in.
pub const TAKEN: u32 = 1;
pub const PUT: u32 = 2;

/// The hash of all that is done to the tree of outputs, with one thing
/// more taken in: the leaf `leaf` at `position`, taken out or put in
/// as `what` says.
pub fn to_tree(so_far: &Digest, what: u32, position: u64, leaf: &Digest) -> Digest {
	let numbers = [position as u32, (position >> 32) as u32, what];
	hash_numbered(Domain::Tree, numbers, &[so_far, leaf])
}

/// Why a step is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
	/// A head, when the transaction before is not whole.
	NotWhole,
	/// A head whose policies are held to more outputs than it has.
	Covered,
	/// An input or an output that the head did not count.
	NoneLeft,
	/// An output, with inputs still to come.
	InputsLeft,
	/// An input that spends an output made in this block, or later.
	TooNew,
	/// An output of no amount.
	NoAmount,
	/// An output with no position left for it.
	Full,
	/// A height too great to be one.
	Height,
	/// An input that spends what is not in the tree of outputs, as it
	/// names it: or an output put where one is.
	NotThere,
	/// An input whose key did not sign the transaction's id.
	Unsigned,
	/// A block that does not make what it spends and is given: no more
	/// of it, and no less.
	Amounts,
	/// A proof that states other than the hashes of the registers that
	/// it is held to.
	Stated,
	/// A thread that does not begin as a block's does.
	Begun,
	/// What the logic asked of a tree is not what was done to it.
	NotDone,
}

/// What one item of a block leaves for the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registers {
	/// How many items there have been.
	pub number: u32,
	/// The id that the transaction in hand is said to have, and what
	/// its parts have come to so far.
	pub id: Digest,
	pub body: Digest,
	/// How many inputs are still to come, how many of them under
	/// policies, how many outputs, and how many operations on names:
	/// and how many of the transaction's first outputs its policies
	/// are held to.
	pub inputs: u32,
	pub policies: u32,
	pub outputs: u32,
	pub operations: u32,
	pub covered: u32,
	/// The block's height.
	pub height: u32,
	/// The position that the next output takes.
	pub next: u64,
	/// What has been spent, and what made: with what the block is
	/// given to begin with among the first.
	pub spent: u128,
	pub made: u128,
	/// The hashes of all the positions spent, of all the outputs made,
	/// and of all that is done to the tree.
	pub spends: Digest,
	pub makes: Digest,
	pub tree: Digest,
	/// The root of the set of all that is known to be signed.
	pub signed: Digest,
}

/// How many words the registers are, as they are on the bus and as
/// they are hashed.
pub const WORDS: usize = 65;

impl Registers {
	/// The registers that a block of the height `height` begins from,
	/// when the next position is `next`, the block is given `given` to
	/// begin with, and what is known to be signed has the root
	/// `signed`.
	pub fn begin(height: u32, next: u64, given: u64, signed: Digest) -> Result<Self, Refused> {
		if height >> 31 != 0 {
			return Err(Refused::Height);
		}
		if next > CAPACITY {
			return Err(Refused::Full);
		}
		Ok(Self {
			number: 0,
			id: [0; 32],
			body: [0; 32],
			inputs: 0,
			policies: 0,
			outputs: 0,
			operations: 0,
			covered: 0,
			height,
			next,
			spent: u128::from(given),
			made: 0,
			spends: [0; 32],
			makes: [0; 32],
			tree: [0; 32],
			signed,
		})
	}

	/// The registers as words, in the order that they are on the bus:
	/// a hash is eight, a position two, a sum four. After the first,
	/// each four are said together there, and are things that change
	/// together.
	pub fn words(&self) -> [u32; WORDS] {
		let mut words = Vec::with_capacity(WORDS);
		let hash = |words: &mut Vec<u32>, hash: &Digest| {
			let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
			words.extend(hash.chunks_exact(4).map(word));
		};
		let wide = |words: &mut Vec<u32>, value: u128, count: usize| {
			words.extend((0..count).map(|at| (value >> (32 * at)) as u32));
		};
		words.push(self.number);
		hash(&mut words, &self.id);
		hash(&mut words, &self.body);
		words.extend([
			self.inputs,
			self.policies,
			self.outputs,
			self.operations,
			self.covered,
		]);
		words.push(self.height);
		wide(&mut words, u128::from(self.next), 2);
		wide(&mut words, self.spent, 4);
		wide(&mut words, self.made, 4);
		for one in [&self.spends, &self.makes, &self.tree, &self.signed] {
			hash(&mut words, one);
		}
		words.try_into().expect("so many words")
	}

	/// The hash of the registers: what a proof states of where a run of
	/// items begins, or ends.
	pub fn hash(&self) -> Digest {
		let bytes: Vec<u8> = self
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		hash_in(Domain::Thread, &[&bytes])
	}

	/// Whether nothing of a transaction is in hand: none of its parts
	/// is still to come, and they came to the id that its head said.
	pub fn whole(&self) -> bool {
		let left = [self.inputs, self.policies, self.outputs, self.operations];
		left == [0; 4] && self.body == self.id
	}

	/// The head of a transaction of `inputs` inputs, `outputs` outputs
	/// and the id `id`. The other counts are the head's too, and are of
	/// things that are not built yet: a transaction with any of them
	/// has a head, and is never whole.
	pub fn head(&self, counts: [u32; 5], id: Digest) -> Result<Self, Refused> {
		let [inputs, policies, outputs, operations, covered] = counts;
		if !self.whole() {
			return Err(Refused::NotWhole);
		}
		if covered > outputs {
			return Err(Refused::Covered);
		}
		Ok(Self {
			number: self.number + 1,
			id,
			body: payment::head(inputs, policies, outputs, operations, covered),
			inputs,
			policies,
			outputs,
			operations,
			covered,
			..*self
		})
	}

	/// An input, which spends the output at `position`: one of
	/// `amount` that was paid to the key whose hash is `key`, with the
	/// bytes `memo`, made at the height `made`. The leaf that is taken
	/// out of the tree is given with the registers.
	pub fn input(
		&self,
		key: &Digest,
		amount: u64,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
	) -> Result<(Self, Digest), Refused> {
		if self.inputs == 0 {
			return Err(Refused::NoneLeft);
		}
		if made >= self.height {
			return Err(Refused::TooNew);
		}
		let commitment = payment::commitment(key, amount);
		let leaf = payment::leaf(&commitment, memo, amount, made);
		let mut place = [0; 32];
		place[..8].copy_from_slice(&position.to_le_bytes());
		let after = Self {
			number: self.number + 1,
			body: payment::with_input(&self.body, &commitment, position),
			inputs: self.inputs - 1,
			spent: self.spent + u128::from(amount),
			spends: hash_in(Domain::Spends, &[&self.spends, &place[..8]]),
			tree: to_tree(&self.tree, TAKEN, position, &leaf),
			..*self
		};
		Ok((after, leaf))
	}

	/// An output, which takes the next position. The leaf that is put
	/// into the tree is given with the registers.
	pub fn output(&self, output: &Output) -> Result<(Self, Digest), Refused> {
		if self.inputs != 0 || self.policies != 0 {
			return Err(Refused::InputsLeft);
		}
		if self.outputs == 0 {
			return Err(Refused::NoneLeft);
		}
		if output.amount == 0 {
			return Err(Refused::NoAmount);
		}
		if self.next >= CAPACITY {
			return Err(Refused::Full);
		}
		let (item, leaf) = (output.item(), output.leaf(self.height));
		let after = Self {
			number: self.number + 1,
			body: payment::with_output(&self.body, &item),
			outputs: self.outputs - 1,
			next: self.next + 1,
			made: self.made + u128::from(output.amount),
			makes: hash_in(Domain::Makes, &[&self.makes, &item]),
			tree: to_tree(&self.tree, PUT, self.next, &leaf),
			..*self
		};
		Ok((after, leaf))
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::logic::{CAPACITY, PUT, Refused, Registers, TAKEN, WORDS, to_tree};
	use crate::payment::{self, Output, Transaction};

	/// An output for the tests.
	fn output(of: u8) -> Output {
		Output {
			key: [of; 32],
			amount: 1000 + u64::from(of),
			memo: [of + 1; 20],
		}
	}

	/// The registers that the tests begin from.
	fn begun() -> Registers {
		Registers::begin(9, 100, 50, [7; 32]).unwrap()
	}

	#[test]
	fn logic_begins() {
		let registers = begun();
		assert!(registers.whole());
		assert_eq!(
			(registers.height, registers.next, registers.spent),
			(9, 100, 50)
		);
		assert_eq!((registers.number, registers.made), (0, 0));
		assert_eq!(registers.signed, [7; 32]);
		assert_eq!(
			Registers::begin(1 << 31, 0, 0, [0; 32]),
			Err(Refused::Height)
		);
		assert_eq!(
			Registers::begin(1, CAPACITY + 1, 0, [0; 32]),
			Err(Refused::Full)
		);
		assert!(Registers::begin(1, CAPACITY, 0, [0; 32]).is_ok());
	}

	#[test]
	fn logic_words() {
		// Each register is in the words, and so in the hash: no two
		// registers that differ are said the same.
		let registers = begun();
		let words = registers.words();
		assert_eq!(words.len(), WORDS);
		assert_eq!((words[0], words[22], words[23], words[24]), (0, 9, 100, 0));
		let changed = [
			Registers {
				number: 1,
				..registers
			},
			Registers {
				id: [1; 32],
				..registers
			},
			Registers {
				body: [1; 32],
				..registers
			},
			Registers {
				inputs: 1,
				..registers
			},
			Registers {
				policies: 1,
				..registers
			},
			Registers {
				outputs: 1,
				..registers
			},
			Registers {
				operations: 1,
				..registers
			},
			Registers {
				covered: 1,
				..registers
			},
			Registers {
				height: 8,
				..registers
			},
			Registers {
				next: 100 + (1 << 32),
				..registers
			},
			Registers {
				spent: 50 + (1 << 64),
				..registers
			},
			Registers {
				made: 1 << 127,
				..registers
			},
			Registers {
				spends: [1; 32],
				..registers
			},
			Registers {
				makes: [1; 32],
				..registers
			},
			Registers {
				tree: [1; 32],
				..registers
			},
			Registers {
				signed: [1; 32],
				..registers
			},
		];
		for (at, other) in changed.iter().enumerate() {
			assert_ne!(other.words(), words, "register {}", at);
			assert_ne!(other.hash(), registers.hash(), "register {}", at);
			assert!(
				changed[..at]
					.iter()
					.all(|before| before.words() != other.words())
			);
		}
		let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
		assert_eq!(registers.hash(), hash_in(Domain::Thread, &[&bytes]));
	}

	#[test]
	fn logic_transaction() {
		// A transaction, a step at a time: the registers at its end
		// say that it is whole, and what it spent and made.
		let (first, second) = (output(1), output(2));
		let spent = [
			([9; 32], 700u64, [3; 20], 4u32, 17u64),
			([8; 32], 400, [4; 20], 8, 99),
		];
		let commitments: Vec<_> = spent
			.iter()
			.map(|(key, amount, _, _, position)| (payment::commitment(key, *amount), *position))
			.collect();
		let id = Transaction::id_of(&commitments, &[first, second]);
		let registers = begun().head([2, 0, 2, 0, 0], id).unwrap();
		assert!(!registers.whole());
		let mut after = registers;
		let mut leaves = Vec::new();
		for (key, amount, memo, made, position) in spent {
			let (next, leaf) = after.input(&key, amount, &memo, made, position).unwrap();
			assert_eq!(
				leaf,
				payment::leaf(&payment::commitment(&key, amount), &memo, amount, made)
			);
			leaves.push((TAKEN, position, leaf));
			after = next;
		}
		for (at, output) in [first, second].iter().enumerate() {
			assert!(!after.whole());
			let (next, leaf) = after.output(output).unwrap();
			assert_eq!(leaf, output.leaf(9));
			leaves.push((PUT, 100 + at as u64, leaf));
			after = next;
		}
		assert!(after.whole());
		assert_eq!((after.number, after.next), (5, 102));
		assert_eq!((after.spent, after.made), (50 + 1100, 1001 + 1002));
		assert_eq!(after.id, id);
		// The hash of what is done to the tree is of each thing, in
		// the order of the items.
		let tree = leaves
			.iter()
			.fold([0; 32], |so_far, (what, position, leaf)| {
				to_tree(&so_far, *what, *position, leaf)
			});
		assert_eq!(after.tree, tree);
		assert_ne!(
			to_tree(&[0; 32], TAKEN, 5, &[1; 32]),
			to_tree(&[0; 32], PUT, 5, &[1; 32])
		);
		assert_ne!(
			to_tree(&[0; 32], TAKEN, 5, &[1; 32]),
			to_tree(&[0; 32], TAKEN, 5 + (1 << 32), &[1; 32])
		);
		// The hashes of what is spent and made take each in too.
		let mut place = [0u8; 8];
		place.copy_from_slice(&17u64.to_le_bytes());
		let spends = hash_in(Domain::Spends, &[&[0; 32], &place]);
		place.copy_from_slice(&99u64.to_le_bytes());
		assert_eq!(after.spends, hash_in(Domain::Spends, &[&spends, &place]));
		let makes = hash_in(Domain::Makes, &[&[0; 32], &first.item()]);
		assert_eq!(
			after.makes,
			hash_in(Domain::Makes, &[&makes, &second.item()])
		);
		// And another may begin: which it could not before.
		assert!(after.head([0, 0, 1, 0, 0], [1; 32]).is_ok());
		assert_eq!(
			registers.head([0, 0, 1, 0, 0], [1; 32]),
			Err(Refused::NotWhole)
		);
	}

	#[test]
	fn logic_refuses() {
		let made = output(1);
		let id = Transaction::id_of(&[(payment::commitment(&[9; 32], 700), 17)], &[made]);
		let head = begun().head([1, 0, 1, 0, 0], id).unwrap();
		// An output before the inputs are done; an input that spends
		// what this block made, or a later one.
		assert_eq!(head.output(&made), Err(Refused::InputsLeft));
		assert_eq!(
			head.input(&[9; 32], 700, &[3; 20], 9, 17),
			Err(Refused::TooNew)
		);
		assert_eq!(
			head.input(&[9; 32], 700, &[3; 20], 10, 17),
			Err(Refused::TooNew)
		);
		let (spent, _) = head.input(&[9; 32], 700, &[3; 20], 8, 17).unwrap();
		// More inputs than the head counted, or more outputs.
		assert_eq!(
			spent.input(&[9; 32], 700, &[3; 20], 8, 18),
			Err(Refused::NoneLeft)
		);
		let (done, _) = spent.output(&made).unwrap();
		assert!(done.whole());
		assert_eq!(done.output(&made), Err(Refused::NoneLeft));
		// An output of nothing; and one when there is no position left.
		let nothing = Output { amount: 0, ..made };
		assert_eq!(spent.output(&nothing), Err(Refused::NoAmount));
		let full = Registers {
			next: CAPACITY,
			..spent
		};
		assert_eq!(full.output(&made), Err(Refused::Full));
		// Another input than the id was of: every step is taken, and
		// the transaction is not whole at its end.
		let (other, _) = head.input(&[9; 32], 701, &[3; 20], 8, 17).unwrap();
		let (other, _) = other.output(&made).unwrap();
		assert!(!other.whole());
		assert_eq!(other.head([0, 0, 0, 0, 0], [0; 32]), Err(Refused::NotWhole));
		// A head that is held to more outputs than it has; and one with
		// a policy, which nothing yet takes: it is never whole.
		assert_eq!(begun().head([0, 0, 1, 0, 2], id), Err(Refused::Covered));
		let policy = begun().head([1, 1, 0, 0, 0], id).unwrap();
		let (left, _) = policy.input(&[9; 32], 700, &[3; 20], 8, 17).unwrap();
		assert_eq!(left.policies, 1);
		assert!(!left.whole());
		assert_eq!(left.output(&made), Err(Refused::InputsLeft));
	}
}
