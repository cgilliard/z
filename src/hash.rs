//! What the proofs hash with: BLAKE3 under a key for each use, so that
//! what is hashed for one use is never what is hashed for another.
//!
//! Each use is a [`Domain`], and has a number. Its hash is BLAKE3's
//! keyed hash under the key whose first four bytes are that number, the
//! lowest first, and whose other bytes are zero ([`Domain::key`]). So
//! two domains are two functions, and no input of one is an input of
//! the other; and whoever has BLAKE3 can make any hash that is made
//! here.
//!
//! The domains are the variants of one type, and nowhere else: two
//! cannot be given one number, as the compiler would not have it, and
//! there is no use of [`hash_in`] that is not in the list.
//!
//! A circuit that hashes, to check a proof inside another, begins each
//! hash from its key. The key of a domain is fixed, so it costs such a
//! circuit nothing to tell the domains apart: no block is spent on a
//! number.

use crate::blake3::{self, KEY_LEN, OUT_LEN};
use crate::field::F;

/// A hash: what BLAKE3 gives, 32 bytes.
pub type Digest = [u8; OUT_LEN];

/// The uses that the proofs hash for, each with its number. A number is
/// never given to another use, nor is the use of one changed: what is
/// hashed under it is what the chain is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Domain {
	/// What a transcript begins from: what it is a transcript of.
	Transcript = 1,
	/// A part of what a transcript takes in, with more of it to come.
	AbsorbMore = 2,
	/// What a transcript takes in, or the last part of it.
	Absorb = 3,
	/// A challenge that a transcript gives.
	Challenge = 4,
	/// A challenge that is given only for work done: for a number that
	/// is found to make its hash end in zeros.
	Ground = 5,
	/// A leaf of a tree of hashes: some entries of a word.
	Leaf = 6,
	/// A node of such a tree: the hashes of the two under it.
	Node = 7,
	/// What a proof that a proof was checked states: what the check
	/// was of.
	Statement = 8,
	/// A node of the tree of the chain's outputs.
	Outputs = 9,
	/// A node of the tree of the chain's names.
	Names = 10,
	/// What a signature is of: the message, as the key at hand signs
	/// it.
	Signing = 11,
	/// A node of the tree of a key's one-time keys.
	Key = 12,
	/// What an output names a key by: the hash of the key.
	KeyHash = 13,
	/// What is known to be signed: a key, and what it signed.
	Entry = 14,
	/// A node of the tree of all that is known to be signed.
	Signed = 15,
	/// What an output is paid to: a key, or a policy, and an amount.
	Commitment = 16,
	/// An output, as a transaction makes it: what its id and a block's
	/// body take in.
	Item = 17,
	/// An output, as the tree of the chain's outputs holds it: with the
	/// height that it was made at.
	Output = 18,
	/// What a transaction's id begins from: how many of each thing it
	/// has.
	Head = 19,
	/// An input taken into a transaction's id: numbered by the
	/// position that it spends.
	Input = 20,
	/// An output taken into a transaction's id.
	Made = 21,
	/// A position taken into a block's hash of all that it spends.
	Spends = 22,
	/// An output taken into a block's hash of all that it makes.
	Makes = 23,
	/// A thing done to the tree of outputs, taken into the hash of all
	/// that a block does to it: numbered by the position, and by
	/// whether an output is taken out or put in.
	Tree = 24,
	/// The registers of a thread, hashed: where a run of a block's
	/// items begins, or ends.
	Thread = 25,
	/// The first step of an item of the table that work reads:
	/// numbered by which item it is.
	WorkItem = 26,
	/// What the work of a header begins from: the header's hash, and
	/// the nonce.
	WorkSeed = 27,
	/// What the work mixed, hashed: which a header holds.
	WorkMix = 28,
	/// What is held against a target: the mix's hash, and what the
	/// work began from.
	WorkResult = 29,
	/// A header's id: what its work was done on, its nonce and its
	/// mix. It is what the header after names.
	Header = 30,
	/// What a header's work is done on: the id of the header before,
	/// what the chain's proof states, and the hash of the rest.
	HeaderWork = 31,
	/// The rest of a header: what the proofs hold to and do not read.
	HeaderRest = 32,
	/// What a header says its block does: the hash of all that it
	/// spends, and of all that it makes.
	Body = 33,
	/// What a header says the state is after its block: the root of
	/// the outputs, and of the names.
	State = 34,
	/// The bytes of a block's transactions, as they are sent in parts:
	/// by which the parts are known for parts of one thing.
	Parts = 35,
	/// How far a chain has come: what a header states, and what a
	/// block's proof begins from and ends with.
	Reach = 36,
	/// What the outputs after a block are asked for by, of a node that
	/// has them: the block's id.
	StateOf = 37,
	/// The names of a chain's programs as they are kept, and what they
	/// are kept under.
	Setup = 38,
	/// The cache that the items of the work are made from: what its
	/// entries are hashed under is the hash of the text in this domain.
	WorkCache = 39,
	/// How far a block has come, part way through it: what a proof of
	/// some of a block ends with, and the proof of the next of it
	/// begins from.
	Within = 40,
	/// A name, as the chain knows it: the hash of its characters.
	Name = 41,
	/// What a name is registered as: which is its leaf in the tree of
	/// names.
	Record = 42,
	/// The commitment to registering a name: of the name, a salt, and
	/// the owner that it is to have.
	NameCommit = 43,
	/// What the key that owns a name signs, for the name's record to
	/// become another.
	NameUpdate = 44,
	/// A transaction's id, with an operation on names taken in:
	/// numbered by its kind, and by a position.
	Operation = 45,
	/// All that is done to the tree of names, with one thing more
	/// taken in.
	Named = 46,
	/// A node of the tree of a policy's leaves.
	Policy = 47,
	/// A leaf of a policy, with one condition more taken in.
	PolicyLeaf = 48,
	/// A condition of a policy: numbered by its kind, and by the
	/// numbers that it has.
	Condition = 49,
	/// The keys of a condition, with one more taken in.
	Keys = 50,
	/// What a lock of a policy is: the hash of what opens it.
	Lock = 51,
	/// The outputs that a transaction's policies are held to: one of
	/// them, and the hash of those after it.
	Covered = 52,
	/// What the keys of a channel sign: the channel and the outputs,
	/// numbered by the state.
	Rebind = 53,
	/// A node of the tree of the leaves that a header's miner's bytes
	/// are the root of, by the nodes' convention ([`crate::auxiliary`]).
	Aux = 54,
	/// What a consensus file is known by, and voted for by
	/// ([`crate::consensus`]).
	Consensus = 55,
	/// A wallet's id: of its key that signs on the message layer
	/// ([`crate::sealed`]); and that key, of the wallet's seed.
	Wallet = 56,
	Identity = 57,
	/// What a wallet's announcement is known by, a sealed message, and
	/// the nodes a wallet is reached at.
	Announced = 58,
	Sealed = 59,
	Point = 60,
	/// A wallet's phrase: the check of its words, and the seed that it
	/// is ([`crate::phrase`]); and the key that a wallet's secret is
	/// locked under, of its password ([`crate::wallet`]).
	Phrase = 61,
	Seed = 62,
	Password = 63,
	/// A name under a name, `label@name`: what it is reached by, as a
	/// wallet is by its id ([`crate::subname`]).
	Subname = 64,
	/// The tag of a wallet that pays: of its address and a secret it
	/// keeps; what a receipt and the payer's word are signatures of; and
	/// what a burn's memo is the hash of ([`crate::proofs`]).
	Sender = 65,
	Receipt = 66,
	Burn = 67,
	/// The keys of the outputs of a state made at once, for a network
	/// that is not the main one ([`crate::fill`]).
	Fill = 68,
}

impl Domain {
	/// The key that is hashed under in this domain.
	pub fn key(self) -> [u8; KEY_LEN] {
		let mut key = [0; KEY_LEN];
		key[..4].copy_from_slice(&(self as u32).to_le_bytes());
		key
	}
}

/// The hash of `parts` in the domain `domain`, numbered by `numbers`:
/// the key that is hashed under has them after the domain's own
/// number. It is for a hash of two hashes that is also of a number or
/// two, which a block has no room for beside them: a number costs
/// nothing in the key. A domain that is hashed in this way is hashed
/// in no other.
pub fn hash_numbered(domain: Domain, numbers: [u32; 3], parts: &[&[u8]]) -> Digest {
	let mut key = domain.key();
	for (four, number) in key[4..16].chunks_exact_mut(4).zip(numbers) {
		four.copy_from_slice(&number.to_le_bytes());
	}
	blake3::keyed_chunk(&key, parts).expect("no more than a chunk")
}

/// How many elements are hashed as one chunk, at the most.
const MOST: usize = 64;

/// The hash of `parts`, one after another with nothing between them, in
/// the domain `domain`.
pub fn hash_in(domain: Domain, parts: &[&[u8]]) -> Digest {
	// What is hashed here is nearly always less than a chunk, and is
	// hashed as one.
	if let Some(hash) = blake3::keyed_chunk(&domain.key(), parts) {
		return hash;
	}
	let mut hasher = blake3::Hasher::new_keyed(&domain.key());
	for part in parts {
		hasher.update(part);
	}
	hasher.finalize()
}

/// The hash of `elements`, as their bytes one after another, in the
/// domain `domain`.
pub fn hash_elements(domain: Domain, elements: &[F]) -> Digest {
	// Sixty-four elements are a chunk: so many, or fewer, are hashed
	// from where they are written out together.
	if elements.len() <= MOST {
		let mut bytes = [0; MOST * F::BYTES];
		for (own, element) in bytes.chunks_exact_mut(F::BYTES).zip(elements) {
			own.copy_from_slice(&element.to_bytes());
		}
		return hash_in(domain, &[&bytes[..F::BYTES * elements.len()]]);
	}
	let mut hasher = blake3::Hasher::new_keyed(&domain.key());
	for element in elements {
		hasher.update(&element.to_bytes());
	}
	hasher.finalize()
}

#[cfg(test)]
mod test {
	use crate::blake3;
	use crate::hash::{Domain, hash_elements, hash_in, hash_numbered};
	use crate::testing::elements;

	#[test]
	fn hash_key() {
		// The number, its lowest byte first, and nothing after it.
		let mut key = [0u8; 32];
		key[0] = 4;
		assert_eq!(Domain::Challenge.key(), key);
		key[0] = 1;
		assert_eq!(Domain::Transcript.key(), key);
	}

	#[test]
	fn hash_domains() {
		// It is the hash that BLAKE3 has under the key of the domain,
		// of the parts as one input.
		let key = Domain::Absorb.key();
		assert_eq!(
			hash_in(Domain::Absorb, &[b"some", b"", b"parts"]),
			blake3::keyed_hash(&key, b"someparts")
		);
		assert_eq!(hash_in(Domain::Absorb, &[]), blake3::keyed_hash(&key, b""));
		// One input, in two domains, has two hashes: and neither is the
		// plain hash of it.
		let absorbed = hash_in(Domain::Absorb, &[b"input"]);
		assert_ne!(absorbed, hash_in(Domain::AbsorbMore, &[b"input"]));
		assert_ne!(absorbed, blake3::hash(b"input"));
	}

	#[test]
	fn hash_of_elements() {
		// Elements are hashed as their bytes.
		let all = elements(1, 5);
		let bytes: Vec<u8> = all.iter().flat_map(|e| e.to_bytes()).collect();
		assert_eq!(
			hash_elements(Domain::Leaf, &all),
			hash_in(Domain::Leaf, &[&bytes])
		);
		assert_eq!(hash_elements(Domain::Leaf, &[]), hash_in(Domain::Leaf, &[]));
	}

	#[test]
	fn hash_numbers() {
		// A numbered hash is the hash under the domain's key with the
		// numbers after its own: each number is in it, and with no
		// number it is the domain's plain hash.
		let parts: [&[u8]; 2] = [&[1; 32], &[2; 32]];
		let mut key = Domain::Tree.key();
		key[4] = 7;
		key[8] = 8;
		key[12] = 9;
		let whole: Vec<u8> = parts.concat();
		let numbered = hash_numbered(Domain::Tree, [7, 8, 9], &parts);
		assert_eq!(numbered, blake3::keyed_hash(&key, &whole));
		for other in [[6, 8, 9], [7, 0, 9], [7, 8, 1]] {
			assert_ne!(hash_numbered(Domain::Tree, other, &parts), numbered);
		}
		assert_eq!(
			hash_numbered(Domain::Tree, [0; 3], &parts),
			hash_in(Domain::Tree, &parts)
		);
	}

	#[test]
	fn hash_long() {
		// What is no more than a chunk is hashed as one, and what is
		// more as BLAKE3 hashes anything: it is the one hash either way,
		// on each side of where a chunk ends.
		let key = Domain::Leaf.key();
		let bytes: Vec<u8> = (0..2100u32).map(|at| (at * 7 + 3) as u8).collect();
		for len in [63, 64, 65, 1023, 1024, 1025, 2048, 2100] {
			let (first, second) = bytes[..len].split_at(len / 3);
			let whole = blake3::keyed_hash(&key, &bytes[..len]);
			assert_eq!(
				hash_in(Domain::Leaf, &[first, second]),
				whole,
				"{} bytes",
				len
			);
		}
		for count in [63, 64, 65, 130] {
			let all = elements(2, count);
			let bytes: Vec<u8> = all.iter().flat_map(|e| e.to_bytes()).collect();
			let whole = blake3::keyed_hash(&key, &bytes);
			assert_eq!(
				hash_elements(Domain::Leaf, &all),
				whole,
				"{} elements",
				count
			);
		}
	}
}
