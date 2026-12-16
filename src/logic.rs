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
//! - Inputs come before outputs: and those under policies
//!   ([`crate::policy`]) after the others. The conditions of the leaf
//!   that such an input shows hold.
//! - A transaction's head says how many of its outputs are covered,
//!   from the first, and what their hash is. Each covered output is
//!   held to that as it comes: the hash is of it and of the hash of
//!   those still to come, which is nothing after the last.
//! - An input spends an output that was made in a block before this
//!   one: the height that the output's leaf has is less than the
//!   block's. So an output is never spent in the block that makes it.
//! - An output has an amount, and takes the next position.
//! - An operation on names ([`crate::name`]) comes after the outputs.
//!   A commit is an output of no amount, and there is one in a block
//!   at the most; a reveal takes its commitment's output out, in the
//!   blocks that it may, and there are five at the most; an update
//!   names another owner; a sweep takes out the output of a
//!   commitment that is past its time. What a reveal and an update
//!   ask of the tree of names is taken into a hash, as what is asked
//!   of the tree of outputs is.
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
use crate::name::{self, COMMIT, REVEAL, REVEAL_FROM, REVEAL_UNTIL, Record, SWEEP, UPDATE};
use crate::names::to_names;
use crate::payment::{self, MEMO, Output};
use crate::policy::{self, Spend};
use crate::tree::EMPTY;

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
	/// A head that covers more outputs than it has, or says a hash
	/// of none: or an output that is not what the head's hash says
	/// of the covered ones, or is not covered where one is to come.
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
	/// An operation on names, with outputs still to come.
	OutputsLeft,
	/// A commit, in a block that has as many as a block may: or a
	/// reveal, in one that has as many of those.
	Commits,
	Reveals,
	/// A reveal that is too soon after its commitment, or too late:
	/// or a sweep of a commitment whose time is not past.
	Window,
	/// A reveal whose commitment is not where it says, or is not of
	/// that salt and that record.
	NoCommitment,
	/// A reveal of a name whose place is taken: or an update of a
	/// name that is another's place's.
	Taken,
	/// An update of a name that is not registered.
	NotRegistered,
	/// An update to the owner that the name has.
	SameOwner,
	/// A reveal of a record whose number is not nothing, or an update to
	/// a record whose number is not one more than the name's
	/// ([`Record::serial`]).
	Serial,
	/// An update whose key is not the name's owner.
	NotOwner,
	/// An operation on names, where there are no names at hand to
	/// do it to.
	Unnamed,
	/// A head that counts more inputs under policies than inputs.
	Policies,
	/// An input under a policy that shows what is no leaf of one: no
	/// condition, or too many, or one that is none; or not one thing
	/// shown for each, of the kind that the condition asks.
	NoLeaf,
	/// A condition that keys sign, whose signers are not its keys,
	/// each in its place: or not as many as it asks, or not with the
	/// one-time key that it asks.
	Signers,
	/// A lock that what is shown does not open.
	Closed,
	/// A condition on the block's height, or on the output's age,
	/// that is not yet met.
	Locked,
	/// A state that is not above what a condition says: or is no
	/// number that a state may be.
	State,
	/// Covered outputs that are not what a condition says: or none,
	/// where a condition is of them.
	Covenant,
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
	/// The hash of the covered outputs that are still to come
	/// ([`crate::policy::cover`]): nothing, when none is.
	pub cover: Digest,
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
	/// The hash of all that is done to the tree of names.
	pub names: Digest,
	/// How many commits the block has had, and how many reveals.
	pub commits: u32,
	pub reveals: u32,
	/// How many of the transaction's inputs are under policies, as its
	/// head said: an input whose leaf has a covenant, or is a channel's,
	/// is to be the only one ([`Registers::spend`]).
	pub bound: u32,
	/// The root of the set of all that is known to be signed.
	pub signed: Digest,
}

/// How many words the registers are, as they are on the bus and as
/// they are hashed.
pub const WORDS: usize = 85;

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
			names: [0; 32],
			commits: 0,
			reveals: 0,
			bound: 0,
			cover: [0; 32],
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
		for one in [&self.spends, &self.makes, &self.tree, &self.names] {
			hash(&mut words, one);
		}
		words.extend([self.commits, self.reveals, self.bound, 0]);
		hash(&mut words, &self.cover);
		hash(&mut words, &self.signed);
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

	/// The head of a transaction of the id `id`: of `inputs` inputs,
	/// of which the last `policies` are under policies, `outputs`
	/// outputs, of which the first `covered` are covered and have the
	/// hash `cover`, and `operations` operations on names. That the
	/// covered outputs have that hash is found as they come.
	pub fn head(&self, counts: [u32; 5], id: Digest, cover: &Digest) -> Result<Self, Refused> {
		let [inputs, policies, outputs, operations, covered] = counts;
		if !self.whole() {
			return Err(Refused::NotWhole);
		}
		if policies > inputs {
			return Err(Refused::Policies);
		}
		if covered > outputs || (covered == 0) != (*cover == EMPTY) {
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
			cover: *cover,
			bound: policies,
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
		// Those under policies come after the others.
		if self.inputs == self.policies {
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

	/// An input under a policy, which spends the output at the
	/// position that `spend` says: one with the bytes `memo`, made at
	/// the height `made`, and paid to the policy whose leaf the spend
	/// shows. Every other input has come. The leaf's conditions hold
	/// ([`Spend::holds`]): but that their signers signed is not looked
	/// at here, as that an input's key did is not. The leaf that is
	/// taken out of the tree is given with the registers.
	pub fn spend(
		&self,
		spend: &Spend,
		memo: &[u8; MEMO],
		made: u32,
	) -> Result<(Self, Digest), Refused> {
		if self.policies == 0 {
			return Err(Refused::NoneLeft);
		}
		if self.inputs != self.policies {
			return Err(Refused::InputsLeft);
		}
		if made >= self.height {
			return Err(Refused::TooNew);
		}
		spend.holds(self.height, made, &self.cover)?;
		// A covenant names the outputs that are to be made, and not how
		// much is spent into them: and a channel's keys sign the outputs
		// and the state, and not which output they are spent from. Two
		// such inputs in one transaction would each hold by the same
		// outputs, and the second would be spent with nothing to show for
		// it. So an input of such a leaf is the only one under a policy.
		if spend.binds_outputs() && self.bound != 1 {
			return Err(Refused::Covenant);
		}
		let commitment = spend.commitment();
		let leaf = payment::leaf(&commitment, memo, spend.amount, made);
		let after = Self {
			number: self.number + 1,
			body: payment::with_input(&self.body, &commitment, spend.position),
			inputs: self.inputs - 1,
			policies: self.policies - 1,
			spent: self.spent + u128::from(spend.amount),
			spends: self.spent_at(spend.position),
			tree: to_tree(&self.tree, TAKEN, spend.position, &leaf),
			..*self
		};
		Ok((after, leaf))
	}

	/// An output that is covered, which takes the next position: when
	/// `rest` is the hash of the covered outputs after it, which is
	/// nothing after the last. It and they have the hash that the
	/// head said. The leaf that is put into the tree is given with
	/// the registers.
	pub fn held(&self, output: &Output, rest: &Digest) -> Result<(Self, Digest), Refused> {
		let last = self.covered == 1;
		let said = policy::covered(&output.item(), rest) == self.cover;
		if self.covered == 0 || !said || last != (*rest == EMPTY) {
			return Err(Refused::Covered);
		}
		let (after, leaf) = self.made(output)?;
		let after = Self {
			covered: self.covered - 1,
			cover: *rest,
			..after
		};
		Ok((after, leaf))
	}

	/// An output that is not covered, which takes the next position:
	/// every covered output has come. The leaf that is put into the
	/// tree is given with the registers.
	pub fn output(&self, output: &Output) -> Result<(Self, Digest), Refused> {
		if self.covered != 0 {
			return Err(Refused::Covered);
		}
		self.made(output)
	}

	/// What every output is held to, and does.
	fn made(&self, output: &Output) -> Result<(Self, Digest), Refused> {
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

	/// What every operation on names is held to: one is still to
	/// come, and no input or output is.
	fn operation(&self) -> Result<(), Refused> {
		if self.inputs != 0 || self.policies != 0 {
			return Err(Refused::InputsLeft);
		}
		if self.outputs != 0 {
			return Err(Refused::OutputsLeft);
		}
		if self.operations == 0 {
			return Err(Refused::NoneLeft);
		}
		Ok(())
	}

	/// The hash of all the positions spent, with `position` taken in.
	fn spent_at(&self, position: u64) -> Digest {
		hash_in(Domain::Spends, &[&self.spends, &position.to_le_bytes()])
	}

	/// A commit: the commitment `commit`, which is made an output of
	/// no amount with the bytes `memo`, at the next position. A block
	/// has no more of them than it may. The leaf that is put into the
	/// tree of outputs is given with the registers.
	pub fn commit(&self, commit: &Digest, memo: &[u8; MEMO]) -> Result<(Self, Digest), Refused> {
		self.operation()?;
		if self.commits >= name::COMMITS {
			return Err(Refused::Commits);
		}
		if self.next >= CAPACITY {
			return Err(Refused::Full);
		}
		let item = payment::item(commit, memo, 0);
		let leaf = payment::leaf(commit, memo, 0, self.height);
		let after = Self {
			number: self.number + 1,
			body: payment::with_operation(&self.body, COMMIT, 0, &item),
			operations: self.operations - 1,
			next: self.next + 1,
			makes: hash_in(Domain::Makes, &[&self.makes, &item]),
			tree: to_tree(&self.tree, PUT, self.next, &leaf),
			commits: self.commits + 1,
			..*self
		};
		Ok((after, leaf))
	}

	/// A reveal of `record`, whose commitment was made with the salt
	/// `salt`: the output of that commitment lies at `position`, has
	/// the bytes `memo`, and was made at the height `made`, which is
	/// in an earlier block and not too long ago. A block has no more
	/// reveals than it may. The leaf that is taken out of the tree of
	/// outputs is given with the registers: that it is there, and
	/// that the name's place has none, is for whoever has the trees.
	pub fn reveal(
		&self,
		record: &Record,
		salt: &Digest,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
	) -> Result<(Self, Digest), Refused> {
		self.operation()?;
		if self.reveals >= name::REVEALS {
			return Err(Refused::Reveals);
		}
		let since = self.height.checked_sub(made).ok_or(Refused::Window)?;
		if !(REVEAL_FROM..=REVEAL_UNTIL).contains(&since) {
			return Err(Refused::Window);
		}
		if record.serial() != 0 {
			return Err(Refused::Serial);
		}
		let leaf = payment::leaf(&record.commit(salt), memo, 0, made);
		let hash = record.hash();
		let after = Self {
			number: self.number + 1,
			body: payment::with_operation(&self.body, REVEAL, 0, &hash),
			operations: self.operations - 1,
			spends: self.spent_at(position),
			makes: hash_in(Domain::Makes, &[&self.makes, &hash]),
			tree: to_tree(&self.tree, TAKEN, position, &leaf),
			names: to_names(&self.names, record.name.place(), &EMPTY, &hash),
			reveals: self.reveals + 1,
			..*self
		};
		Ok((after, leaf))
	}

	/// An update of a name to `record`, when `old` is what the name is
	/// registered as: it is the same name, and another owner. That the
	/// owner's key signed is not looked at here.
	pub fn update(&self, record: &Record, old: &Record) -> Result<Self, Refused> {
		self.operation()?;
		if old.name != record.name {
			return Err(Refused::Taken);
		}
		if old.owner == record.owner {
			return Err(Refused::SameOwner);
		}
		if old.serial().checked_add(1) != Some(record.serial()) {
			return Err(Refused::Serial);
		}
		let (was, hash) = (old.hash(), record.hash());
		Ok(Self {
			number: self.number + 1,
			body: payment::with_operation(&self.body, UPDATE, 0, &hash),
			operations: self.operations - 1,
			makes: hash_in(Domain::Makes, &[&self.makes, &hash]),
			names: to_names(&self.names, record.name.place(), &was, &hash),
			..*self
		})
	}

	/// A sweep of the output at `position`: one of no amount, which is
	/// a commitment's, with the commitment `commitment` and the bytes
	/// `memo`, made at the height `made`, which is past the time that
	/// it could be revealed in. The leaf that is taken out of the tree
	/// of outputs is given with the registers.
	pub fn sweep(
		&self,
		commitment: &Digest,
		memo: &[u8; MEMO],
		made: u32,
		position: u64,
	) -> Result<(Self, Digest), Refused> {
		self.operation()?;
		let since = self.height.checked_sub(made).ok_or(Refused::Window)?;
		if since <= REVEAL_UNTIL {
			return Err(Refused::Window);
		}
		let leaf = payment::leaf(commitment, memo, 0, made);
		let after = Self {
			number: self.number + 1,
			body: payment::with_operation(&self.body, SWEEP, position, &EMPTY),
			operations: self.operations - 1,
			spends: self.spent_at(position),
			tree: to_tree(&self.tree, TAKEN, position, &leaf),
			..*self
		};
		Ok((after, leaf))
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::logic::{CAPACITY, PUT, Refused, Registers, TAKEN, WORDS, to_tree};
	use crate::name::{COMMIT, Name, Op, REVEAL, Record, SWEEP, UPDATE};
	use crate::names::to_names;
	use crate::payment::{self, Output, Transaction};
	use crate::policy::{self, Condition, Policy, Shown, Spend};
	use crate::signature::Secret;
	use crate::tree::EMPTY;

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
				cover: [1; 32],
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
		let registers = begun().head([2, 0, 2, 0, 0], id, &EMPTY).unwrap();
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
		assert!(after.head([0, 0, 1, 0, 0], [1; 32], &EMPTY).is_ok());
		assert_eq!(
			registers.head([0, 0, 1, 0, 0], [1; 32], &EMPTY),
			Err(Refused::NotWhole)
		);
	}

	#[test]
	fn logic_policies() {
		// A transaction with an input by a key and one under a policy,
		// and three outputs, of which the first two are covered.
		let outputs = [output(1), output(2), output(3)];
		let cover = policy::cover(&outputs[..2]);
		let policy = Policy(vec![
			vec![Condition::After(9), Condition::Lock(policy::lock(&[5; 32]))],
			vec![Condition::Outputs(cover)],
			vec![Condition::After(10)],
		]);
		let shown = |index: u32, shown: Vec<Shown>| Spend {
			shown,
			..Spend::of(&policy, index, 700, 17).unwrap()
		};
		let spend = shown(0, vec![Shown::Nothing, Shown::Opened([5; 32])]);
		let commitment = spend.commitment();
		assert_eq!(commitment, payment::commitment(&policy.root(), 700));
		let by_key = payment::commitment(&[9; 32], 600);
		let id = Transaction::id_under(&[(by_key, 16), (commitment, 17)], 1, &outputs, 2, &[]);
		let head = begun().head([2, 1, 3, 0, 2], id, &cover).unwrap();
		assert_eq!((head.cover, head.covered, head.policies), (cover, 2, 1));
		assert_eq!(head.body, payment::head(2, 1, 3, 0, 2));
		// The input by a key comes first: and then no other is one.
		let memo = [3; 20];
		assert_eq!(
			head.spend(&spend, &memo, 8).err(),
			Some(Refused::InputsLeft)
		);
		let (keyed, _) = head.input(&[9; 32], 600, &memo, 8, 16).unwrap();
		let again = keyed.input(&[9; 32], 600, &memo, 8, 18);
		assert_eq!(again.err(), Some(Refused::NoneLeft));
		assert_eq!(
			keyed.held(&outputs[0], &EMPTY).err(),
			Some(Refused::Covered)
		);
		// The input under the policy: its conditions hold, and it is
		// taken in as an input is, by the commitment of what it spends.
		let (spent, leaf) = keyed.spend(&spend, &memo, 8).unwrap();
		assert_eq!(leaf, payment::leaf(&commitment, &memo, 700, 8));
		assert_eq!((spent.inputs, spent.policies, spent.number), (0, 0, 3));
		assert_eq!(
			spent.body,
			payment::with_input(&keyed.body, &commitment, 17)
		);
		assert_eq!(spent.spent, keyed.spent + 700);
		let place = 17u64.to_le_bytes();
		assert_eq!(
			spent.spends,
			hash_in(Domain::Spends, &[&keyed.spends, &place])
		);
		assert_eq!(spent.tree, to_tree(&keyed.tree, TAKEN, 17, &leaf));
		assert_eq!((spent.cover, spent.covered), (cover, 2));
		// One whose output was made in this block: and those whose
		// conditions do not hold.
		assert_eq!(keyed.spend(&spend, &memo, 9).err(), Some(Refused::TooNew));
		let closed = shown(0, vec![Shown::Nothing, Shown::Opened([6; 32])]);
		assert_eq!(keyed.spend(&closed, &memo, 8).err(), Some(Refused::Closed));
		let locked = shown(2, vec![Shown::Nothing]);
		assert_eq!(keyed.spend(&locked, &memo, 8).err(), Some(Refused::Locked));
		let unshown = shown(0, vec![Shown::Nothing]);
		assert_eq!(keyed.spend(&unshown, &memo, 8).err(), Some(Refused::NoLeaf));
		assert_eq!(spent.spend(&spend, &memo, 8).err(), Some(Refused::NoneLeft));
		// A covenant is held to the covered outputs that the head
		// said: these, and no others.
		let covenant = shown(1, vec![Shown::Nothing]);
		assert!(keyed.spend(&covenant, &memo, 8).is_ok());
		// And only where it is the one input under a policy: two such
		// inputs in one transaction would both hold by these outputs,
		// which are made once.
		let two = begun().head([2, 2, 3, 0, 2], id, &cover).unwrap();
		assert_eq!(two.bound, 2);
		assert_eq!(
			two.spend(&covenant, &memo, 8).err(),
			Some(Refused::Covenant)
		);
		assert!(two.spend(&spend, &memo, 8).is_ok());
		let other = Registers {
			cover: policy::cover(&outputs[..1]),
			..keyed
		};
		assert_eq!(
			other.spend(&covenant, &memo, 8).err(),
			Some(Refused::Covenant)
		);

		// The covered outputs come first, each held to the hash: of
		// it, and of the hash of those after it.
		assert_eq!(spent.output(&outputs[0]).err(), Some(Refused::Covered));
		let rest = policy::cover(&outputs[1..2]);
		let (first, leaf) = spent.held(&outputs[0], &rest).unwrap();
		assert_eq!((first.covered, first.cover), (1, rest));
		assert_eq!(leaf, outputs[0].leaf(9));
		assert_eq!(
			first.body,
			payment::with_output(&spent.body, &outputs[0].item())
		);
		assert_eq!((first.outputs, first.next, first.made), (2, 101, 1001));
		assert_eq!(first.tree, to_tree(&spent.tree, PUT, 100, &leaf));
		// Another output, or another hash of the rest.
		assert_eq!(spent.held(&outputs[1], &rest).err(), Some(Refused::Covered));
		assert_eq!(
			spent.held(&outputs[0], &EMPTY).err(),
			Some(Refused::Covered)
		);
		assert_eq!(
			spent.held(&outputs[0], &cover).err(),
			Some(Refused::Covered)
		);
		// After the last there is nothing: and then an output is not
		// covered.
		let (second, _) = first.held(&outputs[1], &EMPTY).unwrap();
		assert_eq!((second.covered, second.cover), (0, EMPTY));
		assert_eq!(
			second.held(&outputs[2], &EMPTY).err(),
			Some(Refused::Covered)
		);
		let (last, _) = second.output(&outputs[2]).unwrap();
		assert!(last.whole());
		// A head that says fewer are covered than its hash is of: the
		// last that it counts is not the last of the hash.
		let fewer = Registers {
			covered: 1,
			..spent
		};
		assert_eq!(fewer.held(&outputs[0], &rest).err(), Some(Refused::Covered));
		// Covered outputs have a hash, and none have none.
		let none = begun().head([0, 0, 1, 0, 1], id, &EMPTY);
		assert_eq!(none, Err(Refused::Covered));
		let some = begun().head([0, 0, 1, 0, 0], id, &cover);
		assert_eq!(some, Err(Refused::Covered));
	}

	#[test]
	fn logic_refuses() {
		let made = output(1);
		let id = Transaction::id_of(&[(payment::commitment(&[9; 32], 700), 17)], &[made]);
		let head = begun().head([1, 0, 1, 0, 0], id, &EMPTY).unwrap();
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
		assert_eq!(
			other.head([0, 0, 0, 0, 0], [0; 32], &EMPTY),
			Err(Refused::NotWhole)
		);
		// A head that covers more outputs than it has; and one that
		// counts more inputs under policies than inputs.
		assert_eq!(
			begun().head([0, 0, 1, 0, 2], id, &[1; 32]),
			Err(Refused::Covered)
		);
		assert_eq!(
			begun().head([1, 2, 0, 0, 0], id, &EMPTY),
			Err(Refused::Policies)
		);
		// An input that is under a policy is no input of a key: and
		// until it has come, no output does.
		let policy = begun().head([1, 1, 1, 0, 0], id, &EMPTY).unwrap();
		let by_key = policy.input(&[9; 32], 700, &[3; 20], 8, 17);
		assert_eq!(by_key, Err(Refused::NoneLeft));
		assert!(!policy.whole());
		assert_eq!(policy.output(&made), Err(Refused::InputsLeft));
	}

	fn record(name: &str, owner: u8) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner: [owner; 32],
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn logic_operations() {
		// A transaction of an output and four operations on names, one
		// of each kind: each a step, which leaves the registers as its
		// rule says, and the transaction whole at the end.
		let (alice, later) = (record("alice", 1), record("alice", 2).with_serial(1));
		let (salt, memo) = ([8; 32], [6; 20]);
		let commit = record("bob", 1).commit(&salt);
		let secret = Secret::new(&[6; 32], 2);
		let transaction = Transaction {
			inputs: Vec::new(),
			outputs: vec![output(1)],
			operations: vec![
				Op::Commit { commit, memo },
				Op::Reveal {
					record: alice,
					salt,
					position: 55,
				},
				Op::Update {
					record: later,
					was: alice.hash(),
					key: secret.public(),
					signature: secret.sign(0, &later.to_sign(&alice.hash())),
				},
				Op::Sweep { position: 56 },
			],
			..Transaction::default()
		};
		let begun = Registers::begin(400, 100, 1001, [7; 32]).unwrap();
		let head = begun
			.head([0, 0, 1, 4, 0], transaction.id(), &EMPTY)
			.unwrap();
		assert_eq!((head.operations, head.commits, head.reveals), (4, 0, 0));
		// None of them while an output is still to come.
		let left = Some(Refused::OutputsLeft);
		assert_eq!(head.commit(&commit, &memo).err(), left);
		assert_eq!(head.reveal(&alice, &salt, &memo, 394, 55).err(), left);
		assert_eq!(head.update(&later, &alice).err(), left);
		assert_eq!(head.sweep(&commit, &memo, 100, 56).err(), left);
		let (made, _) = head.output(&output(1)).unwrap();

		// A commit: an output of no amount, at the next position.
		let (committed, leaf) = made.commit(&commit, &memo).unwrap();
		let item = payment::item(&commit, &memo, 0);
		assert_eq!(leaf, payment::leaf(&commit, &memo, 0, 400));
		let to_be = Registers {
			number: made.number + 1,
			body: payment::with_operation(&made.body, COMMIT, 0, &item),
			operations: 3,
			next: 102,
			makes: hash_in(Domain::Makes, &[&made.makes, &item]),
			tree: to_tree(&made.tree, PUT, 101, &leaf),
			commits: 1,
			..made
		};
		assert_eq!(committed, to_be);
		// A block has one.
		assert_eq!(
			committed.commit(&commit, &memo).err(),
			Some(Refused::Commits)
		);

		// A reveal: its commitment's output taken out, and its record
		// asked of the tree of names, where nothing was.
		let (revealed, taken) = committed.reveal(&alice, &salt, &memo, 394, 55).unwrap();
		assert_eq!(taken, payment::leaf(&alice.commit(&salt), &memo, 0, 394));
		let place = alice.name.place();
		let to_be = Registers {
			number: committed.number + 1,
			body: payment::with_operation(&committed.body, REVEAL, 0, &alice.hash()),
			operations: 2,
			spends: hash_in(Domain::Spends, &[&committed.spends, &55u64.to_le_bytes()]),
			makes: hash_in(Domain::Makes, &[&committed.makes, &alice.hash()]),
			tree: to_tree(&committed.tree, TAKEN, 55, &taken),
			names: to_names(&committed.names, place, &EMPTY, &alice.hash()),
			reveals: 1,
			..committed
		};
		assert_eq!(revealed, to_be);
		// From six blocks after its commitment, to 288 blocks after:
		// and not sooner, nor in the commitment's own block, nor
		// before it.
		for (made, held) in [
			(394, true),
			(112, true),
			(111, false),
			(395, false),
			(399, false),
			(400, false),
			(401, false),
		] {
			let took = committed.reveal(&alice, &salt, &memo, made, 55);
			assert_eq!(took.is_ok(), held, "made at {}", made);
			assert!(held || took.err() == Some(Refused::Window));
		}

		// An update: the record asked of the tree of names, in the
		// place of the one that was there, which had another owner.
		let updated = revealed.update(&later, &alice).unwrap();
		let to_be = Registers {
			number: revealed.number + 1,
			body: payment::with_operation(&revealed.body, UPDATE, 0, &later.hash()),
			operations: 1,
			makes: hash_in(Domain::Makes, &[&revealed.makes, &later.hash()]),
			names: to_names(&revealed.names, place, &alice.hash(), &later.hash()),
			..revealed
		};
		assert_eq!(updated, to_be);
		assert_eq!(
			revealed.update(&alice, &alice).err(),
			Some(Refused::SameOwner)
		);
		let other = record("bob", 9);
		assert_eq!(revealed.update(&later, &other).err(), Some(Refused::Taken));

		// A sweep: the output of a commitment that is past its time,
		// taken out.
		let (swept, taken) = updated.sweep(&commit, &memo, 111, 56).unwrap();
		assert_eq!(taken, payment::leaf(&commit, &memo, 0, 111));
		let to_be = Registers {
			number: updated.number + 1,
			body: payment::with_operation(&updated.body, SWEEP, 56, &EMPTY),
			operations: 0,
			spends: hash_in(Domain::Spends, &[&updated.spends, &56u64.to_le_bytes()]),
			tree: to_tree(&updated.tree, TAKEN, 56, &taken),
			..updated
		};
		assert_eq!(swept, to_be);
		for (made, held) in [
			(111, true),
			(0, true),
			(112, false),
			(399, false),
			(400, false),
		] {
			let took = updated.sweep(&commit, &memo, made, 56);
			assert_eq!(took.is_ok(), held, "made at {}", made);
			assert!(held || took.err() == Some(Refused::Window));
		}
		assert_eq!(
			updated.sweep(&commit, &memo, 401, 56).err(),
			Some(Refused::Window)
		);
		// The transaction is whole, by its id: which is of each
		// operation, in its place.
		assert!(swept.whole());
		assert_eq!((swept.commits, swept.reveals, swept.number), (1, 1, 6));
		// As words: the hash of what was asked of the names, and the
		// two counts, before the set.
		let words = swept.words();
		assert_eq!(words[65..69], [1, 1, 0, 0]);
		assert_eq!(
			words[57],
			u32::from_le_bytes(swept.names[..4].try_into().unwrap())
		);
		assert_eq!((words[69], words[77]), (0, 0x0707_0707));
		// None when none is to come, nor with an input to come: nor a
		// commit with no position left for its output.
		let none = Some(Refused::NoneLeft);
		assert_eq!(swept.commit(&commit, &memo).err(), none);
		assert_eq!(swept.reveal(&alice, &salt, &memo, 394, 55).err(), none);
		assert_eq!(swept.update(&alice, &later).err(), none);
		assert_eq!(swept.sweep(&commit, &memo, 100, 56).err(), none);
		let spends = begun.head([1, 0, 0, 1, 0], [9; 32], &EMPTY).unwrap();
		assert_eq!(
			spends.commit(&commit, &memo).err(),
			Some(Refused::InputsLeft)
		);
		let full = Registers::begin(400, CAPACITY, 0, [7; 32]).unwrap();
		let full = full.head([0, 0, 0, 1, 0], [9; 32], &EMPTY).unwrap();
		assert_eq!(full.commit(&commit, &memo).err(), Some(Refused::Full));
		// Five reveals in a block, and no sixth.
		let mut many = begun.head([0, 0, 0, 6, 0], [9; 32], &EMPTY).unwrap();
		for _ in 0..5 {
			many = many.reveal(&alice, &salt, &memo, 394, 55).unwrap().0;
		}
		let sixth = many.reveal(&alice, &salt, &memo, 394, 55);
		assert_eq!((many.reveals, sixth.err()), (5, Some(Refused::Reveals)));
		// The counts are the block's: a head leaves them as they are.
		let next = swept.head([0, 0, 0, 1, 0], [9; 32], &EMPTY).unwrap();
		assert_eq!((next.commits, next.reveals), (1, 1));
		assert_eq!(next.commit(&commit, &memo).err(), Some(Refused::Commits));
	}

	#[test]
	fn logic_serials() {
		// A record's number: nothing, of one that a name is revealed as,
		// and one more than the last with each update. A record of any
		// other number is refused, though all else of it is as it may be:
		// so no update that was signed for can be done again.
		let (salt, memo) = ([8; 32], [6; 20]);
		let begun = Registers::begin(400, 100, 1001, [7; 32]).unwrap();
		let head = begun.head([0, 0, 0, 3, 0], [9; 32], &EMPTY).unwrap();
		let alice = record("alice", 1);
		let (revealed, _) = head.reveal(&alice, &salt, &memo, 394, 55).unwrap();
		for serial in [1, 2, u32::MAX] {
			let numbered = alice.with_serial(serial);
			assert_eq!(
				head.reveal(&numbered, &salt, &memo, 394, 55).err(),
				Some(Refused::Serial),
				"revealed as {}",
				serial
			);
		}
		// An update, from the record of the number nothing.
		let later = record("alice", 2);
		assert!(revealed.update(&later.with_serial(1), &alice).is_ok());
		for serial in [0, 2, u32::MAX] {
			assert_eq!(
				revealed.update(&later.with_serial(serial), &alice).err(),
				Some(Refused::Serial),
				"updated to {}",
				serial
			);
		}
		// And from one of another number: the record that it had before
		// is not what it may be given again, nor one further on.
		let was = alice.with_serial(7);
		assert!(revealed.update(&later.with_serial(8), &was).is_ok());
		for serial in [0, 7, 9] {
			assert_eq!(
				revealed.update(&later.with_serial(serial), &was).err(),
				Some(Refused::Serial),
				"updated from 7 to {}",
				serial
			);
		}
		// Nor does the number go round, past the last.
		let last = alice.with_serial(u32::MAX);
		assert_eq!(
			revealed.update(&later.with_serial(0), &last).err(),
			Some(Refused::Serial)
		);
	}
}
