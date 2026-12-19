//! Policies: outputs that are not one key's to spend, but whoever
//! meets their conditions', as they are outside any proof.
//!
//! # A policy
//!
//! A tree of sixteen leaves at the most ([`DEPTH`]), each a list of
//! conditions that are all to hold ([`Condition`]). The root of the
//! tree stands where the hash of a key does in an output's commitment
//! ([`crate::payment::commitment`]): on the chain, an output under a
//! policy is as any other. Whoever spends it shows one leaf, where it
//! lies in the tree and the hashes beside the way up, and what each of
//! the leaf's conditions asks to be shown ([`Spend`]). The other
//! leaves are not seen: they are the other ways that the output could
//! have been spent.
//!
//! # The conditions
//!
//! | condition | holds when |
//! |---|---|
//! | [`Condition::Signed`] | so many of its keys signed the transaction's id: that many, and no more |
//! | [`Condition::Lock`] | what is shown hashes to it ([`lock`]) |
//! | [`Condition::After`] | the block's height is at least this |
//! | [`Condition::Older`] | the output was made at least this many blocks before |
//! | [`Condition::State`] | the state that the spend says is above this |
//! | [`Condition::Outputs`] | the transaction's covered outputs are these, by their hash |
//! | [`Condition::Rebind`] | so many of its keys signed the channel, the covered outputs and the state |
//!
//! A threshold of keys is one condition. A payment that is claimed
//! with a secret, or taken back after a time, is two leaves: a lock
//! with a key, and a height with another key. No more than twelve
//! keys sign for a leaf, over all its conditions ([`SIGNERS`]): an
//! input is proven in one part of a block's proof, and that is the
//! signatures that a part has room for.
//!
//! # The covered outputs
//!
//! A transaction says how many of its outputs, from the first, its
//! policies are held to: the **covered** outputs. Their hash
//! ([`cover`]) is what a covenant names ([`Condition::Outputs`]): an
//! output under one can only be spent into those outputs. The hash
//! takes the outputs in from the last to the first, so that whoever
//! goes through them from the first holds one hash, of those still to
//! come, and comes to nothing when all have come ([`covered`]).
//!
//! # A channel
//!
//! The keys of [`Condition::Rebind`] sign no transaction. They sign
//! the channel, a state's number, and the outputs that the state pays
//! out to ([`rebind`]): so the signature holds for any output of that
//! channel that it is used on, and a later state can be put in the
//! place of an earlier one wherever that lies on the chain. With
//! [`Condition::State`] beside it, an output says that only a later
//! state may spend it. Each signature is by the one-time key of the
//! state's own number, so a key signs no two states with one of them.
//!
//! # The hashes
//!
//! Each is of one block. A condition is its kind and its numbers, in
//! the key that it is hashed under, and one hash: of a threshold's
//! keys, taken in one after another ([`keys`]), or a lock, or the
//! covered outputs. A leaf is its conditions, taken in one after
//! another. The tree's nodes are of the two under them, and a leaf
//! that the policy has not is nothing.
//!
//! That the keys signed is not looked at by [`Spend::holds`], as the
//! logic of a block does not look at an input's signature
//! ([`crate::logic`]): a proof looks each up among what is known to
//! be signed. [`Spend::signed`] is that, outside a proof.

use crate::hash::{Digest, Domain, hash_in, hash_numbered};
use crate::logic::Refused;
use crate::payment::{self, Output};
use crate::signature::{Public, Signature};
use crate::tree::{self, EMPTY};

/// How many levels a policy's tree has: so that it has sixteen leaves
/// at the most.
pub const DEPTH: usize = 4;
/// How many conditions a leaf has at the most, and how many keys a
/// condition.
pub const CONDITIONS: usize = 4;
pub const KEYS: usize = 32;
/// How many keys sign for a leaf at the most, over all its conditions:
/// as many signatures as one part of a block's proof has room for,
/// since an input is proven in one. A key that signs takes a row of
/// the climbs table for each of its levels and 21 for the way up the
/// set of what is signed, and the policy's way 4 more: twelve keys of
/// the most levels are 12 × (20 + 21) + 4 = 496 of the largest part's
/// 512. (Policies are for channels, which ask for two of two.)
pub const SIGNERS: u32 = 12;
/// What a number of a condition is less than: a height, an age, a
/// state. As a height is.
pub const NUMBER: u32 = 1 << 31;

/// The kinds of condition, as a condition's hash is numbered.
pub const SIGNED: u32 = 1;
pub const LOCK: u32 = 2;
pub const AFTER: u32 = 3;
pub const OLDER: u32 = 4;
pub const STATE: u32 = 5;
pub const OUTPUTS: u32 = 6;
pub const REBIND: u32 = 7;

/// A condition of a leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
	/// `by` of the keys of these hashes sign the transaction's id.
	Signed { by: u32, keys: Vec<Digest> },
	/// A value that hashes to this is shown ([`lock`]).
	Lock(Digest),
	/// The block's height is at least this.
	After(u32),
	/// The output was made at least this many blocks before.
	Older(u32),
	/// The state that the spend says is above this.
	State(u32),
	/// The transaction's covered outputs have this hash ([`cover`]).
	Outputs(Digest),
	/// `by` of the keys of these hashes sign the channel, the
	/// transaction's covered outputs, and the state that the spend
	/// says ([`rebind`]): each with the one-time key of that state's
	/// number.
	Rebind {
		by: u32,
		keys: Vec<Digest>,
		channel: Digest,
	},
}

/// The hash of the keys of a condition, each a key's hash, taken in
/// one after another from `from`: which is nothing, but for a
/// channel's keys, which are taken in after the channel.
pub fn keys(from: &Digest, keys: &[Digest]) -> Digest {
	let with = |so_far: Digest, key: &Digest| hash_in(Domain::Keys, &[&so_far, key]);
	keys.iter().fold(*from, with)
}

/// What a lock is, that `shown` opens.
pub fn lock(shown: &Digest) -> Digest {
	hash_in(Domain::Lock, &[shown])
}

/// The hash of covered outputs: of the one whose item is `item`, when
/// `rest` is the hash of those after it, which is nothing after the
/// last.
pub fn covered(item: &Digest, rest: &Digest) -> Digest {
	hash_in(Domain::Covered, &[item, rest])
}

/// The hash of `outputs`, as the covered outputs of a transaction:
/// nothing, of none.
pub fn cover(outputs: &[Output]) -> Digest {
	let with = |rest: Digest, output: &Output| covered(&output.item(), &rest);
	outputs.iter().rev().fold(EMPTY, with)
}

/// What the keys of the channel `channel` sign, for the state of the
/// number `state` to pay out to the outputs of the hash `cover`.
pub fn rebind(channel: &Digest, cover: &Digest, state: u32) -> Digest {
	hash_numbered(Domain::Rebind, [state, 0, 0], &[channel, cover])
}

/// The hash of a leaf so far, with the condition of the hash
/// `condition` taken in.
pub fn with_condition(so_far: &Digest, condition: &Digest) -> Digest {
	hash_in(Domain::PolicyLeaf, &[so_far, condition])
}

/// The hash of the leaf that `conditions` are.
pub fn leaf(conditions: &[Condition]) -> Digest {
	let with = |so_far: Digest, condition: &Condition| with_condition(&so_far, &condition.hash());
	conditions.iter().fold(EMPTY, with)
}

/// Whether `by` of `keys` is a threshold: at least one of them, no
/// more than there are, and no more keys than a condition may have.
fn threshold(by: u32, keys: &[Digest]) -> bool {
	by >= 1 && by as usize <= keys.len() && keys.len() <= KEYS
}

/// Whether `conditions` are a leaf: at least one, no more than a leaf
/// may have, each of them a condition, and no more keys signing for
/// all of them than may.
pub fn sound(conditions: &[Condition]) -> bool {
	let signers = |condition: &Condition| match condition {
		Condition::Signed { by, .. } | Condition::Rebind { by, .. } => u64::from(*by),
		_ => 0,
	};
	(1..=CONDITIONS).contains(&conditions.len())
		&& conditions.iter().all(Condition::sound)
		&& conditions.iter().map(signers).sum::<u64>() <= u64::from(SIGNERS)
}

impl Condition {
	/// Whether it is a condition: its numbers within what they may
	/// be.
	pub fn sound(&self) -> bool {
		match self {
			Self::Signed { by, keys } | Self::Rebind { by, keys, .. } => threshold(*by, keys),
			Self::After(number) | Self::Older(number) | Self::State(number) => *number < NUMBER,
			Self::Lock(_) | Self::Outputs(_) => true,
		}
	}

	/// What it is hashed as: its kind, its two numbers, and its hash.
	pub fn said(&self) -> (u32, [u32; 2], Digest) {
		match self {
			Self::Signed { by, keys: listed } => {
				let numbers = [*by, listed.len() as u32];
				(SIGNED, numbers, keys(&EMPTY, listed))
			}
			Self::Lock(lock) => (LOCK, [0; 2], *lock),
			Self::After(height) => (AFTER, [*height, 0], EMPTY),
			Self::Older(blocks) => (OLDER, [*blocks, 0], EMPTY),
			Self::State(above) => (STATE, [*above, 0], EMPTY),
			Self::Outputs(cover) => (OUTPUTS, [0; 2], *cover),
			Self::Rebind {
				by,
				keys: listed,
				channel,
			} => {
				let numbers = [*by, listed.len() as u32];
				(REBIND, numbers, keys(channel, listed))
			}
		}
	}

	pub fn hash(&self) -> Digest {
		let (kind, [first, second], hash) = self.said();
		hash_numbered(Domain::Condition, [kind, first, second], &[&hash])
	}
}

/// A policy, as whoever makes one has it: its leaves, each a list of
/// conditions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy(pub Vec<Vec<Condition>>);

impl Policy {
	/// Whether it is one: it has a leaf, and no more than a tree
	/// holds; and each of them is a leaf ([`sound`]).
	pub fn sound(&self) -> bool {
		(1..=1 << DEPTH).contains(&self.0.len()) && self.0.iter().all(|leaf| sound(leaf))
	}

	/// The hash of the tree's part at the place `place` of the level
	/// `level`.
	fn at(&self, level: usize, place: usize) -> Digest {
		match level {
			0 => self
				.0
				.get(place)
				.map_or(EMPTY, |conditions| leaf(conditions)),
			_ => {
				let (left, right) = (
					self.at(level - 1, 2 * place),
					self.at(level - 1, 2 * place + 1),
				);
				tree::node(Domain::Policy, &left, &right)
			}
		}
	}

	/// The root: what an output under the policy is paid to.
	pub fn root(&self) -> Digest {
		self.at(DEPTH, 0)
	}

	/// The hashes beside the way up from the leaf `index`, the lowest
	/// first.
	pub fn beside(&self, index: u32) -> [Digest; DEPTH] {
		std::array::from_fn(|level| self.at(level, (index as usize >> level) ^ 1))
	}
}

/// What a spend shows for a condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
	/// For each key of a condition that keys sign, in the condition's
	/// order: the key and its signature, if it signs.
	Signers(Vec<Option<(Public, Signature)>>),
	/// What opens a lock.
	Opened(Digest),
	/// Nothing: the condition is of the block, the output or the
	/// transaction.
	Nothing,
}

/// An input under a policy: the output that it spends, named by its
/// amount and its position; the leaf of the policy that is shown,
/// where it lies in the policy's tree, and the hashes beside the way
/// up; what is shown for each of the leaf's conditions; and the state
/// that the spend is of, where a condition asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
	pub amount: u64,
	pub position: u64,
	pub conditions: Vec<Condition>,
	pub index: u32,
	pub beside: [Digest; DEPTH],
	pub shown: Vec<Shown>,
	pub state: u32,
}

impl Spend {
	/// A spend of the output of `amount` at `position` under `policy`,
	/// by its leaf `index`, with nothing shown yet.
	pub fn of(policy: &Policy, index: u32, amount: u64, position: u64) -> Option<Self> {
		let conditions = policy.0.get(index as usize)?.clone();
		Some(Self {
			amount,
			position,
			shown: Vec::new(),
			index,
			beside: policy.beside(index),
			conditions,
			state: 0,
		})
	}

	/// The root of the policy: where the way up from the leaf that is
	/// shown comes to.
	pub fn root(&self) -> Digest {
		let place = u128::from(self.index);
		tree::climb(Domain::Policy, &leaf(&self.conditions), place, &self.beside)
	}

	/// The commitment of the output that it spends.
	pub fn commitment(&self) -> Digest {
		payment::commitment(&self.root(), self.amount)
	}

	/// What the signers of `condition` sign, in a transaction of the
	/// id `id` whose covered outputs have the hash `cover`: if keys
	/// sign for it.
	fn message(&self, condition: &Condition, id: &Digest, cover: &Digest) -> Option<Digest> {
		match condition {
			Condition::Signed { .. } => Some(*id),
			Condition::Rebind { channel, .. } => Some(rebind(channel, cover, self.state)),
			_ => None,
		}
	}

	/// Whether the leaf that is shown is one, and its conditions hold:
	/// in a block of the height `height`, for an output made at the
	/// height `made`, in a transaction whose covered outputs have the
	/// hash `cover`, which is nothing if it covers none. That each
	/// signer signed is not looked at here ([`Spend::signed`]): only
	/// that they are the condition's keys, and as many as it asks.
	pub fn holds(&self, height: u32, made: u32, cover: &Digest) -> Result<(), Refused> {
		let leaf = sound(&self.conditions)
			&& self.shown.len() == self.conditions.len()
			&& self.index >> DEPTH == 0;
		if !leaf {
			return Err(Refused::NoLeaf);
		}
		if self.state >= NUMBER {
			return Err(Refused::State);
		}
		// The signers of a threshold: each the key that is listed in
		// its place, as many as are asked, and each with the one-time
		// key `with`, if that is said.
		type Signers = [Option<(Public, Signature)>];
		let signers = |by: u32, keys: &[Digest], signers: &Signers, with: Option<u32>| {
			let listed = |(hash, signer): (&Digest, &Option<(Public, Signature)>)| {
				signer.as_ref().is_none_or(|(key, signature)| {
					key.hash() == *hash && with.is_none_or(|leaf| signature.leaf == leaf)
				})
			};
			let all = signers.len() == keys.len() && keys.iter().zip(signers).all(listed);
			let signing = signers.iter().flatten().count();
			match all && signing == by as usize {
				true => Ok(()),
				false => Err(Refused::Signers),
			}
		};
		let held = |held: bool, refused: Refused| if held { Ok(()) } else { Err(refused) };
		for (condition, shown) in self.conditions.iter().zip(&self.shown) {
			match (condition, shown) {
				(Condition::Signed { by, keys }, Shown::Signers(shown)) => {
					signers(*by, keys, shown, None)?
				}
				(Condition::Rebind { by, keys, .. }, Shown::Signers(shown)) => {
					// A channel's keys sign outputs: there are some.
					held(*cover != EMPTY, Refused::Covenant)?;
					signers(*by, keys, shown, Some(self.state))?
				}
				(Condition::Lock(lock_of), Shown::Opened(opens)) => {
					held(lock(opens) == *lock_of, Refused::Closed)?
				}
				(Condition::After(at), Shown::Nothing) => held(height >= *at, Refused::Locked)?,
				(Condition::Older(blocks), Shown::Nothing) => {
					let age = height.checked_sub(made);
					held(age.is_some_and(|age| age >= *blocks), Refused::Locked)?
				}
				(Condition::State(above), Shown::Nothing) => {
					held(self.state > *above, Refused::State)?
				}
				(Condition::Outputs(of), Shown::Nothing) => {
					held(*cover != EMPTY && cover == of, Refused::Covenant)?
				}
				_ => return Err(Refused::NoLeaf),
			}
		}
		Ok(())
	}

	/// Whether the leaf that is shown holds the spend to the outputs
	/// that are made: by a covenant, or as a channel's, whose keys sign
	/// them. Such a spend is the only one under a policy in its
	/// transaction ([`crate::logic::Registers::spend`]).
	pub fn binds_outputs(&self) -> bool {
		let binds = |condition: &Condition| {
			matches!(condition, Condition::Outputs(_) | Condition::Rebind { .. })
		};
		self.conditions.iter().any(binds)
	}

	/// How many keys sign for the leaf that is shown.
	pub fn signers(&self) -> usize {
		let of = |shown: &Shown| match shown {
			Shown::Signers(signers) => signers.iter().flatten().count(),
			_ => 0,
		};
		self.shown.iter().map(of).sum()
	}

	/// Whether the state is said the one way that there is to say it,
	/// where no condition reads it: as nothing. A state is not of a
	/// transaction's id, and whoever passed a transaction on could say
	/// another, with the same id, where nothing holds it: a pool takes
	/// the one.
	pub fn plain(&self) -> bool {
		let reads = |condition: &Condition| {
			matches!(condition, Condition::State(_) | Condition::Rebind { .. })
		};
		self.state == 0 || self.conditions.iter().any(reads)
	}

	/// Each signature that the spend shows, with its key and what it
	/// is to be a signature of: in a transaction of the id `id` whose
	/// covered outputs have the hash `cover`.
	pub fn signatures(&self, id: &Digest, cover: &Digest) -> Vec<(Public, &Signature, Digest)> {
		let mut all = Vec::new();
		for (condition, shown) in self.conditions.iter().zip(&self.shown) {
			let (Some(message), Shown::Signers(signers)) =
				(self.message(condition, id, cover), shown)
			else {
				continue;
			};
			for (key, signature) in signers.iter().flatten() {
				all.push((*key, signature, message));
			}
		}
		all
	}

	/// Whether each of them is a signature of that, by that key.
	pub fn signed(&self, id: &Digest, cover: &Digest) -> bool {
		let signed = |(key, signature, message): &(Public, &Signature, Digest)| {
			signature.verify(key, message)
		};
		self.signatures(id, cover).iter().all(signed)
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Digest, Domain, hash_in, hash_numbered};
	use crate::logic::Refused;
	use crate::payment::{Output, commitment};
	use crate::policy::{
		AFTER, CONDITIONS, Condition, DEPTH, KEYS, LOCK, NUMBER, OLDER, OUTPUTS, Policy, REBIND,
		SIGNED, SIGNERS, STATE, Shown, Spend, cover, covered, keys, leaf, lock, rebind,
		with_condition,
	};
	use crate::signature::Secret;
	use crate::tree::{self, EMPTY};
	use std::sync::OnceLock;

	/// Three keys, for the tests: of four one-time keys each.
	fn secrets() -> &'static [Secret; 3] {
		static KEYS: OnceLock<[Secret; 3]> = OnceLock::new();
		KEYS.get_or_init(|| [1, 2, 3].map(|seed| Secret::new(&[seed; 32], 2)))
	}

	fn hashes() -> Vec<Digest> {
		secrets().iter().map(|key| key.public().hash()).collect()
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: [memo; 32],
			amount,
			memo: [memo; 20],
		}
	}

	#[test]
	fn policy_hashes() {
		// Each hash is of one block, in a domain of its own: a
		// condition is its kind and its numbers, in the key, and a
		// hash.
		let listed = hashes();
		let chained = |from: &Digest| {
			let first = hash_in(Domain::Keys, &[from, &listed[0]]);
			hash_in(Domain::Keys, &[&first, &listed[1]])
		};
		assert_eq!(keys(&EMPTY, &listed[..2]), chained(&EMPTY));
		assert_eq!(keys(&[7; 32], &listed[..2]), chained(&[7; 32]));
		assert_eq!(keys(&EMPTY, &[]), EMPTY);
		let signed = Condition::Signed {
			by: 2,
			keys: listed.clone(),
		};
		let of = |kind: u32, numbers: [u32; 2], hash: &Digest| {
			hash_numbered(Domain::Condition, [kind, numbers[0], numbers[1]], &[hash])
		};
		assert_eq!(signed.hash(), of(SIGNED, [2, 3], &keys(&EMPTY, &listed)));
		assert_eq!(Condition::Lock([5; 32]).hash(), of(LOCK, [0; 2], &[5; 32]));
		assert_eq!(Condition::After(9).hash(), of(AFTER, [9, 0], &EMPTY));
		assert_eq!(Condition::Older(9).hash(), of(OLDER, [9, 0], &EMPTY));
		assert_eq!(Condition::State(9).hash(), of(STATE, [9, 0], &EMPTY));
		assert_eq!(
			Condition::Outputs([6; 32]).hash(),
			of(OUTPUTS, [0; 2], &[6; 32])
		);
		let channel = Condition::Rebind {
			by: 2,
			keys: listed.clone(),
			channel: [7; 32],
		};
		assert_eq!(channel.hash(), of(REBIND, [2, 3], &keys(&[7; 32], &listed)));
		// Other keys, another order of them, another number of them
		// that sign: each is another condition.
		let other = |by: u32, keys: Vec<Digest>| Condition::Signed { by, keys }.hash();
		let swapped = vec![listed[1], listed[0], listed[2]];
		assert_ne!(other(1, listed.clone()), signed.hash());
		assert_ne!(other(2, listed[..2].to_vec()), signed.hash());
		assert_ne!(other(2, swapped), signed.hash());
		// A lock is the hash of what opens it: and what a channel's
		// keys sign is of the channel, the outputs and the state.
		assert_eq!(lock(&[1; 32]), hash_in(Domain::Lock, &[&[1; 32]]));
		let message = hash_numbered(Domain::Rebind, [4, 0, 0], &[&[7; 32], &[8; 32]]);
		assert_eq!(rebind(&[7; 32], &[8; 32], 4), message);
		assert_ne!(rebind(&[7; 32], &[8; 32], 5), message);
		assert_ne!(rebind(&[6; 32], &[8; 32], 4), message);
		assert_ne!(rebind(&[7; 32], &[9; 32], 4), message);
		// The covered outputs are hashed from the last: so that the
		// hash of all of them is of the first, and of the hash of the
		// rest.
		let outputs = [paid(5, 1), paid(6, 2), paid(7, 3)];
		let last = covered(&outputs[2].item(), &EMPTY);
		assert_eq!(cover(&outputs[2..]), last);
		assert_eq!(cover(&outputs[1..]), covered(&outputs[1].item(), &last));
		assert_eq!(
			cover(&outputs),
			covered(&outputs[0].item(), &cover(&outputs[1..]))
		);
		assert_eq!(cover(&[]), EMPTY);
		assert_ne!(cover(&outputs[..2]), cover(&[outputs[1], outputs[0]]));
		// A leaf is its conditions, one after another.
		let both = [signed.clone(), Condition::After(9)];
		let first = with_condition(&EMPTY, &signed.hash());
		assert_eq!(leaf(&both[..1]), first);
		assert_eq!(
			leaf(&both),
			with_condition(&first, &Condition::After(9).hash())
		);
		assert_ne!(leaf(&both), leaf(&[both[1].clone(), both[0].clone()]));
	}

	#[test]
	fn policy_tree() {
		// A policy is a tree of its leaves: the leaf that a spend
		// shows, with the hashes beside its way up, comes to the root.
		let listed = hashes();
		let leaves = vec![
			vec![Condition::Signed {
				by: 2,
				keys: listed.clone(),
			}],
			vec![
				Condition::After(500),
				Condition::Signed {
					by: 1,
					keys: listed[..1].to_vec(),
				},
			],
			vec![Condition::Lock(lock(&[9; 32]))],
		];
		let policy = Policy(leaves.clone());
		assert!(policy.sound());
		// By hand: four levels, and nothing where there is no leaf.
		let node = |left: &Digest, right: &Digest| tree::node(Domain::Policy, left, right);
		let low = [
			node(&leaf(&leaves[0]), &leaf(&leaves[1])),
			node(&leaf(&leaves[2]), &EMPTY),
		];
		let none = node(&EMPTY, &EMPTY);
		let mut root = node(&low[0], &low[1]);
		let mut empty = node(&none, &none);
		for _ in 2..DEPTH {
			root = node(&root, &empty);
			empty = node(&empty, &empty);
		}
		assert_eq!(policy.root(), root);
		for index in 0..3 {
			let spend = Spend::of(&policy, index, 5, 7).unwrap();
			assert_eq!(spend.root(), root);
			assert_eq!(spend.commitment(), commitment(&root, 5));
			// At another place, or with other conditions, it comes to
			// another.
			let moved = Spend {
				index: index ^ 1,
				..spend.clone()
			};
			assert_ne!(moved.root(), root);
			let other = Spend {
				conditions: vec![Condition::After(499)],
				..spend
			};
			assert_ne!(other.root(), root);
		}
		assert!(Spend::of(&policy, 3, 5, 7).is_none());
		// What is no policy: no leaf, or more than the tree holds; a
		// leaf of no condition, or of too many; a condition that is
		// none.
		assert!(!Policy(Vec::new()).sound());
		assert!(Policy(vec![leaves[2].clone(); 1 << DEPTH]).sound());
		assert!(!Policy(vec![leaves[2].clone(); (1 << DEPTH) + 1]).sound());
		assert!(!Policy(vec![Vec::new()]).sound());
		assert!(Policy(vec![vec![Condition::After(1); CONDITIONS]]).sound());
		assert!(!Policy(vec![vec![Condition::After(1); CONDITIONS + 1]]).sound());
		let signed = |by: u32, count: usize| Condition::Signed {
			by,
			keys: vec![[1; 32]; count],
		};
		assert!(signed(1, 1).sound() && signed(KEYS as u32, KEYS).sound());
		assert!(!signed(0, 1).sound() && !signed(2, 1).sound());
		assert!(!signed(1, KEYS + 1).sound() && !signed(0, 0).sound());
		assert!(Condition::After(NUMBER - 1).sound() && !Condition::After(NUMBER).sound());
		assert!(!Condition::Older(NUMBER).sound() && !Condition::State(NUMBER).sound());
		// No more keys sign for a leaf, over all its conditions, than
		// a part of a proof has signatures: though each condition is
		// one.
		let half = SIGNERS / 2;
		assert!(Policy(vec![vec![signed(half, KEYS), signed(half, KEYS)]]).sound());
		let over = vec![signed(half, KEYS), signed(half, KEYS), signed(2, 2)];
		assert!(over.iter().all(Condition::sound) && !Policy(vec![over.clone()]).sound());
		let shown = vec![Shown::Signers(Vec::new()); 3];
		let spend = Spend {
			shown,
			..Spend::of(&Policy(vec![over]), 0, 5, 7).unwrap()
		};
		assert_eq!(spend.holds(1, 0, &EMPTY), Err(Refused::NoLeaf));
	}

	/// A spend of a policy of the one leaf `conditions`, with `shown`.
	fn spend(conditions: Vec<Condition>, shown: Vec<Shown>) -> Spend {
		let policy = Policy(vec![conditions]);
		Spend {
			shown,
			..Spend::of(&policy, 0, 5, 7).unwrap()
		}
	}

	#[test]
	fn policy_holds() {
		// A leaf holds when each of its conditions does: of the
		// block, of the output, and of what is shown.
		let opens = [9; 32];
		let conditions = vec![
			Condition::Lock(lock(&opens)),
			Condition::After(100),
			Condition::Older(10),
		];
		let shown = |opened: Digest| vec![Shown::Opened(opened), Shown::Nothing, Shown::Nothing];
		let good = spend(conditions.clone(), shown(opens));
		assert_eq!(good.holds(105, 95, &EMPTY), Ok(()));
		assert_eq!(good.holds(100, 90, &EMPTY), Ok(()));
		// Too early, too young, and not opened.
		assert_eq!(good.holds(99, 80, &EMPTY), Err(Refused::Locked));
		assert_eq!(good.holds(105, 96, &EMPTY), Err(Refused::Locked));
		assert_eq!(good.holds(105, 106, &EMPTY), Err(Refused::Locked));
		let closed = spend(conditions.clone(), shown([8; 32]));
		assert_eq!(closed.holds(105, 95, &EMPTY), Err(Refused::Closed));
		// What is shown is for the conditions, one for each: and the
		// leaf is one.
		let mut short = good.clone();
		short.shown.pop();
		assert_eq!(short.holds(105, 95, &EMPTY), Err(Refused::NoLeaf));
		let mut other = good.clone();
		other.shown.swap(0, 1);
		assert_eq!(other.holds(105, 95, &EMPTY), Err(Refused::NoLeaf));
		let none = spend(vec![Condition::After(1)], Vec::new());
		let none = Spend {
			conditions: Vec::new(),
			..none
		};
		assert_eq!(none.holds(105, 95, &EMPTY), Err(Refused::NoLeaf));
		let many = spend(
			vec![Condition::After(1); CONDITIONS],
			vec![Shown::Nothing; CONDITIONS],
		);
		assert_eq!(many.holds(105, 95, &EMPTY), Ok(()));
		let more = Spend {
			conditions: vec![Condition::After(1); CONDITIONS + 1],
			shown: vec![Shown::Nothing; CONDITIONS + 1],
			..many.clone()
		};
		assert_eq!(more.holds(105, 95, &EMPTY), Err(Refused::NoLeaf));
		let beyond = Spend {
			index: 1 << DEPTH,
			..many.clone()
		};
		assert_eq!(beyond.holds(105, 95, &EMPTY), Err(Refused::NoLeaf));
		let unsound = spend(vec![Condition::After(NUMBER)], vec![Shown::Nothing]);
		assert_eq!(unsound.holds(u32::MAX, 0, &EMPTY), Err(Refused::NoLeaf));
		// A state: above what the condition says, and a number.
		let state = |state: u32| Spend {
			state,
			..spend(vec![Condition::State(4)], vec![Shown::Nothing])
		};
		assert_eq!(state(5).holds(1, 0, &EMPTY), Ok(()));
		assert_eq!(state(4).holds(1, 0, &EMPTY), Err(Refused::State));
		// Where no condition reads the state, it is said as nothing:
		// by whoever would have a pool take it.
		assert!(state(5).plain() && good.plain());
		let loose = Spend {
			state: 5,
			..good.clone()
		};
		assert!(loose.holds(105, 95, &EMPTY).is_ok() && !loose.plain());
		assert_eq!((good.signers(), state(5).signers()), (0, 0));
		assert_eq!(state(NUMBER).holds(1, 0, &EMPTY), Err(Refused::State));
		// A covenant: the covered outputs are those, and there are
		// some.
		let outputs = [paid(5, 1), paid(6, 2)];
		let held = cover(&outputs);
		let covenant = |of: Digest| spend(vec![Condition::Outputs(of)], vec![Shown::Nothing]);
		assert_eq!(covenant(held).holds(1, 0, &held), Ok(()));
		assert_eq!(
			covenant(held).holds(1, 0, &cover(&outputs[..1])),
			Err(Refused::Covenant)
		);
		assert_eq!(covenant(held).holds(1, 0, &EMPTY), Err(Refused::Covenant));
		assert_eq!(covenant(EMPTY).holds(1, 0, &EMPTY), Err(Refused::Covenant));
	}

	#[test]
	fn policy_signers() {
		// A threshold: so many of its keys sign the transaction's id,
		// each in its place, and no more.
		let (secrets, listed) = (secrets(), hashes());
		let id = [4; 32];
		let conditions = vec![Condition::Signed {
			by: 2,
			keys: listed.clone(),
		}];
		let signer = |at: usize, leaf: u32, message: &Digest| {
			Some((secrets[at].public(), secrets[at].sign(leaf, message)))
		};
		let by = |signing: [bool; 3]| {
			let signers = (0..3).map(|at| signer(at, 1, &id).filter(|_| signing[at]));
			spend(conditions.clone(), vec![Shown::Signers(signers.collect())])
		};
		let good = by([true, false, true]);
		assert_eq!(good.holds(1, 0, &EMPTY), Ok(()));
		assert!(good.signed(&id, &EMPTY));
		assert_eq!(good.signatures(&id, &EMPTY).len(), 2);
		assert_eq!(good.signers(), 2);
		assert!(
			good.signatures(&id, &EMPTY)
				.iter()
				.all(|signer| signer.2 == id)
		);
		// Too few, and too many.
		assert_eq!(
			by([true, false, false]).holds(1, 0, &EMPTY),
			Err(Refused::Signers)
		);
		assert_eq!(
			by([true, true, true]).holds(1, 0, &EMPTY),
			Err(Refused::Signers)
		);
		// A signer who is not the key that is listed there: and one
		// for each key, no more and no fewer.
		let mut swapped = good.clone();
		swapped.shown[0] = Shown::Signers(vec![signer(2, 1, &id), None, signer(0, 1, &id)]);
		assert_eq!(swapped.holds(1, 0, &EMPTY), Err(Refused::Signers));
		let mut short = good.clone();
		short.shown[0] = Shown::Signers(vec![signer(0, 1, &id), signer(1, 1, &id)]);
		assert_eq!(short.holds(1, 0, &EMPTY), Err(Refused::Signers));
		// That they signed is another question: a signature of
		// something else is theirs, and is not of the id.
		let mut forged = good.clone();
		forged.shown[0] = Shown::Signers(vec![signer(0, 1, &[5; 32]), None, signer(2, 1, &id)]);
		assert_eq!(forged.holds(1, 0, &EMPTY), Ok(()));
		assert!(!forged.signed(&id, &EMPTY) && !good.signed(&[5; 32], &EMPTY));

		// A channel: its keys sign the channel, the covered outputs
		// and the state, each with the one-time key of the state's
		// number. And the state is above what the output says.
		let (channel, held) = ([7; 32], cover(&[paid(5, 1)]));
		let conditions = vec![
			Condition::Rebind {
				by: 2,
				keys: listed[..2].to_vec(),
				channel,
			},
			Condition::State(1),
		];
		let rebound = |state: u32, leaves: [u32; 2], of: &Digest| {
			let message = rebind(&channel, of, state);
			let signers = vec![
				signer(0, leaves[0], &message),
				signer(1, leaves[1], &message),
			];
			Spend {
				state,
				..spend(
					conditions.clone(),
					vec![Shown::Signers(signers), Shown::Nothing],
				)
			}
		};
		let good = rebound(2, [2, 2], &held);
		assert_eq!(good.holds(1, 0, &held), Ok(()));
		assert!(good.signed(&id, &held) && good.signed(&[5; 32], &held));
		let message = rebind(&channel, &held, 2);
		assert!(
			good.signatures(&id, &held)
				.iter()
				.all(|signer| signer.2 == message)
		);
		// Not for other outputs, nor for none: nor as another state.
		assert!(!good.signed(&id, &cover(&[paid(5, 2)])));
		assert_eq!(good.holds(1, 0, &EMPTY), Err(Refused::Covenant));
		let other = Spend {
			state: 3,
			..good.clone()
		};
		assert_eq!(other.holds(1, 0, &held), Err(Refused::Signers));
		assert!(!other.signed(&id, &held));
		// A signature by another one-time key than the state's.
		assert_eq!(
			rebound(2, [2, 3], &held).holds(1, 0, &held),
			Err(Refused::Signers)
		);
		// A state that is not above the output's.
		assert_eq!(
			rebound(1, [1, 1], &held).holds(1, 0, &held),
			Err(Refused::State)
		);
		// A signature of a transaction's id is none of a channel's.
		let mut by_id = good.clone();
		by_id.shown[0] = Shown::Signers(vec![signer(0, 2, &id), signer(1, 2, &id)]);
		assert_eq!(by_id.holds(1, 0, &held), Ok(()));
		assert!(!by_id.signed(&id, &held));
	}
}
