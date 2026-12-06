//! How far a chain has come: what the chain's proof states of it,
//! after each block.
//!
//! Five things: the height of the last block; the root of the outputs
//! after it, and the position that the next output takes; the root of
//! the names ([`crate::names`]); and the id of the header before the
//! last block's own, which is the last header whose work the proof
//! shows ([`crate::block`]).
//!
//! A header says, in its statement, the hash of how far the chain has
//! come with its block in ([`crate::header`]). A block's proof states
//! two such hashes, of the chain before the block and after: and it
//! opens the header before, to find that the header named the first
//! of them, and went on from the header that it holds. So what each
//! block's proof begins from is what the block before ended with, and
//! the proofs of a chain's blocks are joined end to end
//! ([`crate::node`]).
//!
//! # Part way through a block
//!
//! A block that is more than one proof holds is proven in parts, each
//! of some of its items in their order ([`crate::leaf`]). What one
//! part ends with and the next begins from is how far the block has
//! come ([`Within`]): the logic's registers as the last item left
//! them, what is kept of the tree of outputs and of the tree of names,
//! and the id of the header before the block's, which the last part
//! wants for how far the chain has come with the block. Its hash is in a domain of its own,
//! so that no proof takes one for the hash of a reach: a chain's
//! proof that ends part way through a block states what no header
//! does.

use crate::hash::{Digest, Domain, hash_in};
use crate::logic::{self, Registers};
use crate::name;
use crate::names;
use crate::outputs::{self, Kept, Outputs};
use crate::tree::Tree;

/// How far a chain has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
	/// The height of the last block.
	pub height: u32,
	/// The position that the next output takes.
	pub next: u64,
	/// The root of the outputs.
	pub outputs: Digest,
	/// The root of the names.
	pub names: Digest,
	/// The id of the header before the last block's: nothing, at the
	/// beginning.
	pub tip: Digest,
}

/// How many words a reach is.
pub const WORDS: usize = 27;

impl Reach {
	/// Where every chain begins: with no block, no output, no name,
	/// and no header before.
	pub fn beginning() -> Self {
		Self {
			height: 0,
			next: 0,
			outputs: Outputs::new().root(),
			names: Tree::new(name::HEIGHT, Domain::Names).root(),
			tip: [0; 32],
		}
	}

	/// The reach after the block that follows: whose header goes on
	/// from the header of the id `before`, and which leaves the
	/// outputs with the root `outputs` and the next position `next`,
	/// and the names with the root `names`.
	pub fn after(&self, before: Digest, next: u64, outputs: Digest, names: Digest) -> Self {
		Self {
			height: self.height + 1,
			next,
			outputs,
			names,
			tip: before,
		}
	}

	/// The reach as words: the height, the next position, and the
	/// three hashes, in the order that they are hashed in.
	pub fn words(&self) -> [u32; WORDS] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let mut words = vec![self.height, self.next as u32, (self.next >> 32) as u32];
		for hash in [&self.outputs, &self.tip, &self.names] {
			words.extend(hash.chunks_exact(4).map(word));
		}
		words.try_into().expect("so many words")
	}

	/// The hash of the reach: what a header states, and what a proof
	/// begins from or ends with. It is of the height, the next
	/// position and a word of nothing, sixteen bytes, and then the
	/// three hashes: the outputs' root, the header's id, and the
	/// names' root.
	pub fn hash(&self) -> Digest {
		let (height, next) = (self.height.to_le_bytes(), self.next.to_le_bytes());
		let hashes = [&self.outputs, &self.tip, &self.names];
		hash_in(
			Domain::Reach,
			&[&height, &next, &[0; 4], hashes[0], hashes[1], hashes[2]],
		)
	}
}

/// How far a block has come, part way through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Within {
	/// The logic's registers, as the last item left them. The set of
	/// what is signed is no part of how far the block has come: each
	/// part of a block has a set of its own.
	pub registers: Registers,
	/// What is kept of the tree of outputs.
	pub kept: Kept,
	/// What is kept of the tree of names.
	pub named: names::Kept,
	/// The id of the header before the block's.
	pub tip: Digest,
}

/// How many words that is, as it is hashed.
pub const WITHIN: usize = 128;

impl Within {
	/// It as words, sixteen bytes to each thing that a row has as one
	/// ([`crate::items`]): the number of the item, and four words of
	/// nothing; the registers but the set, as they are on the bus; the
	/// number of what was last done to the tree, and four words of
	/// nothing; the tree's root, and the hash of what was done; the
	/// same three of the tree of names; and the header's id.
	pub fn words(&self) -> [u32; WITHIN] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let (registers, kept) = (self.registers.words(), self.kept.words());
		let mut words = vec![registers[0], 0, 0, 0];
		words.extend(&registers[1..logic::WORDS - 8]);
		words.extend([kept[0], 0, 0, 0]);
		words.extend(&kept[1..outputs::WORDS]);
		let named = self.named.words();
		words.extend([named[0], 0, 0, 0]);
		words.extend(&named[1..names::WORDS]);
		words.extend(self.tip.chunks_exact(4).map(word));
		words.try_into().expect("so many words")
	}

	/// The hash of it: what a proof of some of a block ends with, and
	/// the proof of the next of it begins from.
	pub fn hash(&self) -> Digest {
		let bytes: Vec<u8> = self
			.words()
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		hash_in(Domain::Within, &[&bytes])
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::logic::Registers;
	use crate::names::{self, Names};
	use crate::outputs::{Kept, Outputs};
	use crate::reach::{Reach, WITHIN, WORDS, Within};

	#[test]
	fn reach_within() {
		// How far a block has come is hashed with each thing in it but
		// the set of what is signed: and is the hash of no reach.
		let registers = Registers::begin(7, 100, 1500, [9; 32]).unwrap();
		let registers = registers.head([1, 0, 2, 0, 0], [3; 32], &[0; 32]).unwrap();
		let kept = Kept {
			number: 4,
			root: [5; 32],
			tree: [6; 32],
		};
		let named = names::Kept {
			number: 2,
			root: [10; 32],
			done: [11; 32],
		};
		let within = Within {
			registers,
			kept,
			named,
			tip: [8; 32],
		};
		let words = within.words();
		assert_eq!((words.len(), WITHIN), (128, 128));
		assert_eq!(words[..5], [1, 0, 0, 0, 0x0303_0303]);
		assert_eq!(words[20..28], [1, 0, 2, 0, 0, 7, 100, 0]);
		// The hash of the covered outputs that are to come is the
		// last of the registers: here, of none.
		assert_eq!(words[72..80], [0; 8]);
		assert_eq!(words[80..85], [4, 0, 0, 0, 0x0505_0505]);
		assert_eq!(words[92], 0x0606_0606);
		assert_eq!(words[100..105], [2, 0, 0, 0, 0x0a0a_0a0a]);
		assert_eq!(
			(words[112], words[120], words[127]),
			(0x0b0b_0b0b, 0x0808_0808, 0x0808_0808)
		);
		let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
		assert_eq!(within.hash(), hash_in(Domain::Within, &[&bytes]));
		assert_ne!(within.hash(), hash_in(Domain::Reach, &[&bytes]));
		let mut other = within;
		other.registers.signed = [1; 32];
		assert_eq!(other.hash(), within.hash());
		let mut others = [within; 12];
		others[9].named.number += 1;
		others[10].named.root[0] ^= 1;
		others[11].named.done[31] ^= 1;
		others[0].registers.number += 1;
		others[1].registers.made += 1;
		others[2].registers.tree[31] ^= 1;
		others[3].kept.number += 1;
		others[4].kept.tree[0] ^= 1;
		others[5].tip[31] ^= 1;
		others[6].registers.names[31] ^= 1;
		others[7].registers.commits += 1;
		others[8].registers.reveals += 1;
		for other in others {
			assert_ne!(other.hash(), within.hash());
		}
	}

	#[test]
	fn reach_hashed() {
		// A reach is its words, and its hash is of them, with a word of
		// nothing after the position.
		let reach = Reach {
			height: 0x0102_0304,
			next: 0x1112_1314_1516_1718,
			outputs: [5; 32],
			names: [8; 32],
			tip: [6; 32],
		};
		let words = reach.words();
		assert_eq!(words.len(), WORDS);
		assert_eq!(words[..3], [0x0102_0304, 0x1516_1718, 0x1112_1314]);
		assert_eq!(
			(words[3], words[10], words[11], words[18]),
			(0x0505_0505, 0x0505_0505, 0x0606_0606, 0x0606_0606)
		);
		assert_eq!((words[19], words[26]), (0x0808_0808, 0x0808_0808));
		let mut bytes: Vec<u8> = words[..3]
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		bytes.extend([0; 4]);
		bytes.extend(words[3..].iter().flat_map(|word| word.to_le_bytes()));
		assert_eq!(bytes.len(), 112);
		assert_eq!(reach.hash(), hash_in(Domain::Reach, &[&bytes]));
		// Each thing is in the hash.
		let others = [
			Reach { height: 1, ..reach },
			Reach { next: 1, ..reach },
			Reach {
				outputs: [7; 32],
				..reach
			},
			Reach {
				tip: [7; 32],
				..reach
			},
			Reach {
				names: [7; 32],
				..reach
			},
		];
		for other in others {
			assert_ne!(other.hash(), reach.hash());
		}
	}

	#[test]
	fn reach_goes_on() {
		// From the beginning, a block at a time.
		let began = Reach::beginning();
		assert_eq!((began.height, began.next, began.tip), (0, 0, [0; 32]));
		assert_eq!(began.outputs, Outputs::new().root());
		assert_eq!(began.names, Names::new().root());
		let first = began.after([1; 32], 2, [2; 32], [9; 32]);
		assert_eq!(
			(first.height, first.next, first.outputs, first.tip),
			(1, 2, [2; 32], [1; 32])
		);
		assert_eq!(first.names, [9; 32]);
		let second = first.after([3; 32], 5, [4; 32], [9; 32]);
		assert_eq!((second.height, second.tip), (2, [3; 32]));
	}
}
