//! How far a chain has come: what the chain's proof states of it,
//! after each block.
//!
//! Four things: the height of the last block; the root of the outputs
//! after it, and the position that the next output takes; and the id
//! of the header before the last block's own, which is the last header
//! whose work the proof shows ([`crate::block`]).
//!
//! A header says, in its statement, the hash of how far the chain has
//! come with its block in ([`crate::header`]). A block's proof states
//! two such hashes, of the chain before the block and after: and it
//! opens the header before, to find that the header named the first
//! of them, and went on from the header that it holds. So what each
//! block's proof begins from is what the block before ended with, and
//! the proofs of a chain's blocks are joined end to end
//! ([`crate::node`]).

use crate::hash::{Digest, Domain, hash_in};
use crate::outputs::Outputs;

/// How far a chain has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reach {
	/// The height of the last block.
	pub height: u32,
	/// The position that the next output takes.
	pub next: u64,
	/// The root of the outputs.
	pub outputs: Digest,
	/// The id of the header before the last block's: nothing, at the
	/// beginning.
	pub tip: Digest,
}

/// How many words a reach is.
pub const WORDS: usize = 19;

impl Reach {
	/// Where every chain begins: with no block, no output, and no
	/// header before.
	pub fn beginning() -> Self {
		Self {
			height: 0,
			next: 0,
			outputs: Outputs::new().root(),
			tip: [0; 32],
		}
	}

	/// The reach after the block that follows: whose header goes on
	/// from the header of the id `before`, and which leaves the
	/// outputs with the root `outputs` and the next position `next`.
	pub fn after(&self, before: Digest, next: u64, outputs: Digest) -> Self {
		Self {
			height: self.height + 1,
			next,
			outputs,
			tip: before,
		}
	}

	/// The reach as words: the height, the next position, and the two
	/// hashes.
	pub fn words(&self) -> [u32; WORDS] {
		let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
		let mut words = vec![self.height, self.next as u32, (self.next >> 32) as u32];
		for hash in [&self.outputs, &self.tip] {
			words.extend(hash.chunks_exact(4).map(word));
		}
		words.try_into().expect("so many words")
	}

	/// The hash of the reach: what a header states, and what a proof
	/// begins from or ends with. It is of the height, the next
	/// position and a word of nothing, sixteen bytes, and then the two
	/// hashes.
	pub fn hash(&self) -> Digest {
		let (height, next) = (self.height.to_le_bytes(), self.next.to_le_bytes());
		hash_in(
			Domain::Reach,
			&[&height, &next, &[0; 4], &self.outputs, &self.tip],
		)
	}
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in};
	use crate::outputs::Outputs;
	use crate::reach::{Reach, WORDS};

	#[test]
	fn reach_hashed() {
		// A reach is its words, and its hash is of them, with a word of
		// nothing after the position.
		let reach = Reach {
			height: 0x0102_0304,
			next: 0x1112_1314_1516_1718,
			outputs: [5; 32],
			tip: [6; 32],
		};
		let words = reach.words();
		assert_eq!(words.len(), WORDS);
		assert_eq!(words[..3], [0x0102_0304, 0x1516_1718, 0x1112_1314]);
		assert_eq!(
			(words[3], words[10], words[11], words[18]),
			(0x0505_0505, 0x0505_0505, 0x0606_0606, 0x0606_0606)
		);
		let mut bytes: Vec<u8> = words[..3]
			.iter()
			.flat_map(|word| word.to_le_bytes())
			.collect();
		bytes.extend([0; 4]);
		bytes.extend(words[3..].iter().flat_map(|word| word.to_le_bytes()));
		assert_eq!(bytes.len(), 80);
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
		let first = began.after([1; 32], 2, [2; 32]);
		assert_eq!(
			(first.height, first.next, first.outputs, first.tip),
			(1, 2, [2; 32], [1; 32])
		);
		let second = first.after([3; 32], 5, [4; 32]);
		assert_eq!((second.height, second.tip), (2, [3; 32]));
	}
}
