//! Signatures: what a transaction is signed with, as they are outside
//! any proof. A key is a tree of one-time keys (XMSS, of Buchmann,
//! Dahmen and Hülsing), each of which signs once by chains of hashes
//! (Winternitz's way). Nothing is used but a hash, so a key is as
//! strong as BLAKE3 is against whoever has a quantum computer and
//! whoever has not.
//!
//! # A one-time signature
//!
//! What is signed is hashed, with the key's public seed, which
//! one-time key of it signs, and a value that the signer makes for the
//! purpose, to 32 bytes: 64 digits of four bits. Three digits more are
//! their check: what the 64 fall short of fifteen by, added, so that no
//! digit can be made greater without another being made less.
//!
//! For each of the 67 digits there is a **chain**: a secret value
//! hashed fifteen times, each step with a tweak that says which key,
//! which chain and which step it is ([`tweak`]). The signature has each
//! chain as far along as its digit; whoever checks hashes each the
//! rest of the way. What is fifteen steps along every chain is the
//! one-time key: and the ends, one after another, are hashed into the
//! one hash that stands for it ([`ends`]). So a signature with a
//! greater digit could be made from this one, and one with a lesser
//! could not: which the check digits are for.
//!
//! # A key
//!
//! The one-time keys are the leaves of a tree ([`crate::tree`]) of
//! `2^height` leaves: sixteen, for a key that an output is paid to. A
//! signature has the hashes beside the way from its leaf to the root.
//! The key, as others know it, is the root, the public seed and the
//! height ([`Public`]): and an output names it by the hash of those.
//!
//! Each leaf signs once. Nothing here, and nothing in what the chain
//! checks, stops a leaf from being used again: it is for whoever holds
//! the key to see that none is.
//!
//! # What the chain is told
//!
//! That a key signed a message is, to a proof, an **entry**: the hash
//! of the key's hash, the message and the leaf that signed
//! ([`entry`]). A proof of signatures makes the entries, and what
//! spends an output looks its entry up.

use crate::blake3;
use crate::hash::{Digest, Domain, hash_in};
use crate::tree::{self, Tree};

/// How many chains a one-time signature has: one for each digit of
/// what is signed, and three for their check.
pub const CHAINS: usize = 67;
/// Of which, those of what is signed.
pub const MESSAGE: usize = 64;
/// How many steps a chain has from its beginning to its end.
pub const STEPS: usize = 15;
/// The height of a key that an output is paid to.
pub const PLAIN: usize = 4;
/// The greatest height that a key may have.
pub const HEIGHT_MOST: usize = 20;

/// The last word of every tweak: so that no tweak is the key of a
/// domain ([`Domain::key`]), which has nothing there.
pub const MARKER: u32 = 0x5349_4700;
/// What a tweak is for: a step of a chain, the taking in of a chain's
/// end, and the three things that only whoever holds the secret makes.
pub const CHAIN: u32 = 1;
pub const END: u32 = 2;
const SECRET: u32 = 3;
const RANDOM: u32 = 4;
const KEYGEN: u32 = 5;

/// The tweak of a hash: the key that BLAKE3 hashes under, as eight
/// words. It says whose key (`seed`), which one-time key of it
/// (`leaf`), which chain, which step, and what the hash is for. A step
/// is said as a single bit, two places up for each step: so the
/// sixteenth, which is where an end is taken in, is the bit thirty.
pub fn tweak(seed: &[u8; 16], leaf: u32, chain: u32, step: u32, what: u32) -> [u32; 8] {
	let word = |at: usize| u32::from_le_bytes([seed[at], seed[at + 1], seed[at + 2], seed[at + 3]]);
	[
		word(0),
		word(4),
		word(8),
		word(12),
		leaf,
		chain,
		1 << (2 * step),
		MARKER | what,
	]
}

/// The hash of `parts`, no more than a block of them, under `tweak`.
fn hashed(tweak: &[u32; 8], parts: &[&[u8]]) -> Digest {
	let mut key = [0; 32];
	for (four, word) in key.chunks_exact_mut(4).zip(tweak) {
		four.copy_from_slice(&word.to_le_bytes());
	}
	blake3::keyed_chunk(&key, parts).expect("less than a chunk")
}

/// One step of a chain: from what it is `step` steps along to the
/// next.
pub fn step(seed: &[u8; 16], leaf: u32, chain: usize, at: usize, value: &Digest) -> Digest {
	hashed(&tweak(seed, leaf, chain as u32, at as u32, CHAIN), &[value])
}

/// The chain `chain`, from `value` at `from` steps along, to its end.
fn to_end(seed: &[u8; 16], leaf: u32, chain: usize, from: usize, value: &Digest) -> Digest {
	(from..STEPS).fold(*value, |value, at| step(seed, leaf, chain, at, &value))
}

/// The hash that stands for a one-time key: the ends of its chains,
/// taken in one after another, each with what the ones before it came
/// to.
pub fn ends(seed: &[u8; 16], leaf: u32, ends: &[Digest]) -> Digest {
	assert!(ends.len() == CHAINS, "ends of another number");
	let taken = |so_far: Digest, (chain, end): (usize, &Digest)| {
		hashed(
			&tweak(seed, leaf, chain as u32, STEPS as u32, END),
			&[&so_far, end],
		)
	};
	ends.iter().enumerate().fold([0; 32], taken)
}

/// What is signed, as the key at hand signs it: the hash of the key's
/// seed, the leaf, the signature's own value, and the message.
pub fn digest(seed: &[u8; 16], leaf: u32, randomizer: &Digest, message: &Digest) -> Digest {
	let leaf = leaf.to_le_bytes();
	hash_in(
		Domain::Signing,
		&[seed, &leaf, &[0; 12], randomizer, message],
	)
}

/// The digits of `digest`, four bits each, the lowest of each byte
/// first: and after them the three of their check.
pub fn digits(digest: &Digest) -> [usize; CHAINS] {
	let mut digits = [0; CHAINS];
	for (at, byte) in digest.iter().enumerate() {
		digits[2 * at] = usize::from(byte & 15);
		digits[2 * at + 1] = usize::from(byte >> 4);
	}
	let check: usize = digits[..MESSAGE].iter().map(|digit| STEPS - digit).sum();
	for at in 0..CHAINS - MESSAGE {
		digits[MESSAGE + at] = check >> (4 * at) & 15;
	}
	digits
}

/// A key, as all know it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Public {
	pub root: Digest,
	pub seed: [u8; 16],
	pub height: usize,
}

impl Public {
	/// What an output names the key by.
	pub fn hash(&self) -> Digest {
		key_hash(&self.root, &self.seed, self.height)
	}
}

/// The hash of a key whose tree has the root `root`.
pub fn key_hash(root: &Digest, seed: &[u8; 16], height: usize) -> Digest {
	hash_in(
		Domain::KeyHash,
		&[root, seed, &(height as u32).to_le_bytes()],
	)
}

/// What says that the key whose hash is `key` signed `message` with its
/// leaf `leaf`.
pub fn entry(key: &Digest, message: &Digest, leaf: u32) -> Digest {
	hash_in(Domain::Entry, &[key, message, &leaf.to_le_bytes()])
}

/// A signature: which leaf of the key signed, the value that it made
/// for the purpose, each chain as far along as its digit, and the
/// hashes beside the way from the leaf to the key's root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
	pub leaf: u32,
	pub randomizer: Digest,
	pub chains: Vec<Digest>,
	pub beside: Vec<Digest>,
}

impl Signature {
	/// The hash of the one-time key that made this, if it is a
	/// signature of `message` by a key whose seed is `seed`: whatever
	/// the signature holds, it is of some one-time key.
	pub fn one_time(&self, seed: &[u8; 16], message: &Digest) -> Digest {
		assert!(self.chains.len() == CHAINS, "chains of another number");
		let digits = digits(&digest(seed, self.leaf, &self.randomizer, message));
		let all = self.chains.iter().zip(digits).enumerate();
		let to: Vec<Digest> = all
			.map(|(chain, (value, digit))| to_end(seed, self.leaf, chain, digit, value))
			.collect();
		ends(seed, self.leaf, &to)
	}

	/// The root of the key that made this, likewise.
	pub fn root(&self, seed: &[u8; 16], message: &Digest) -> Digest {
		let leaf = self.one_time(seed, message);
		tree::climb(Domain::Key, &leaf, u128::from(self.leaf), &self.beside)
	}

	/// Whether this is a signature of `message` by the key `key`: a key
	/// of as many levels as a key may have, and no fewer than one.
	pub fn verify(&self, key: &Public, message: &Digest) -> bool {
		let levels = (1..=HEIGHT_MOST).contains(&key.height);
		let shaped = levels && self.chains.len() == CHAINS && self.beside.len() == key.height;
		let within = u64::from(self.leaf) >> key.height == 0;
		shaped && within && self.root(&key.seed, message) == key.root
	}
}

/// A key, as whoever holds it has it: the secret that all of it is
/// made from, and the tree of its one-time keys.
pub struct Secret {
	secret: Digest,
	public: Public,
	tree: Tree,
}

impl Secret {
	/// The key of `2^height` one-time keys that is made from `from`,
	/// which is to be known to nobody else. To make it is to make every
	/// one-time key: a thousand hashes each.
	pub fn new(from: &Digest, height: usize) -> Self {
		assert!((1..=HEIGHT_MOST).contains(&height), "no key of that height");
		let nothing = [0; 16];
		let secret = hashed(&tweak(&nothing, 0, 0, 0, KEYGEN), &[from]);
		let mut seed = [0; 16];
		seed.copy_from_slice(&hashed(&tweak(&nothing, 0, 1, 0, KEYGEN), &[from])[..16]);
		let mut tree = Tree::new(height, Domain::Key);
		for leaf in 0..1u32 << height {
			let from_start =
				|chain| to_end(&seed, leaf, chain, 0, &start(&secret, &seed, leaf, chain));
			let to: Vec<Digest> = (0..CHAINS).map(from_start).collect();
			tree.put(u128::from(leaf), ends(&seed, leaf, &to));
		}
		let public = Public {
			root: tree.root(),
			seed,
			height,
		};
		Self {
			secret,
			public,
			tree,
		}
	}

	/// The key as all know it.
	pub fn public(&self) -> Public {
		self.public
	}

	/// Signs `message` with the leaf `leaf`: which is to sign nothing
	/// else, ever. That it does not is for whoever calls to see to.
	pub fn sign(&self, leaf: u32, message: &Digest) -> Signature {
		assert!(
			u64::from(leaf) >> self.public.height == 0,
			"a leaf that the key has not"
		);
		let seed = &self.public.seed;
		let randomizer = hashed(&tweak(seed, leaf, 0, 0, RANDOM), &[&self.secret, message]);
		let digits = digits(&digest(seed, leaf, &randomizer, message));
		let along = |(chain, digit): (usize, usize)| {
			let from = start(&self.secret, seed, leaf, chain);
			(0..digit).fold(from, |value, at| step(seed, leaf, chain, at, &value))
		};
		Signature {
			leaf,
			randomizer,
			chains: digits.into_iter().enumerate().map(along).collect(),
			beside: self.tree.beside(u128::from(leaf)),
		}
	}
}

/// Where the chain `chain` of the leaf `leaf` begins: a value that
/// only whoever has the secret can make.
fn start(secret: &Digest, seed: &[u8; 16], leaf: u32, chain: usize) -> Digest {
	hashed(&tweak(seed, leaf, chain as u32, 0, SECRET), &[secret])
}

#[cfg(test)]
mod test {
	use crate::hash::Domain;
	use crate::signature::{
		CHAINS, MESSAGE, Public, STEPS, Secret, digest, digits, ends, entry, key_hash, step, tweak,
	};

	/// A key for the tests: small, as making one is every leaf's work.
	fn key(of: u8, height: usize) -> Secret {
		Secret::new(&[of; 32], height)
	}

	#[test]
	fn signature_tweaks() {
		// No two tweaks are the same, and none is the key of a domain.
		let seed = [7; 16];
		let all = [
			tweak(&seed, 0, 0, 0, 1),
			tweak(&seed, 1, 0, 0, 1),
			tweak(&seed, 0, 1, 0, 1),
			tweak(&seed, 0, 0, 1, 1),
			tweak(&seed, 0, 0, 0, 2),
			tweak(&[8; 16], 0, 0, 0, 1),
		];
		for (at, one) in all.iter().enumerate() {
			assert!(all[..at].iter().all(|other| other != one));
			assert_ne!(one[7], 0);
		}
		assert_eq!(Domain::Key.key()[28..], [0; 4]);
		// A step is one bit, and the sixteenth is the highest but one.
		assert_eq!(tweak(&seed, 0, 0, 0, 1)[6], 1);
		assert_eq!(tweak(&seed, 0, 0, STEPS as u32, 2)[6], 1 << 30);
		assert_eq!(
			tweak(&seed, 5, 9, 0, 1)[..6],
			[0x0707_0707, 0x0707_0707, 0x0707_0707, 0x0707_0707, 5, 9]
		);
	}

	#[test]
	fn signature_digits() {
		// The digits of what is signed, and their check: every digit
		// fifteen checks to nothing, and every digit nothing to 960.
		let most = digits(&[0xff; 32]);
		assert!(most[..MESSAGE].iter().all(|digit| *digit == 15));
		assert_eq!(most[MESSAGE..], [0, 0, 0]);
		let least = digits(&[0; 32]);
		assert_eq!(least[MESSAGE..], [960 & 15, 960 >> 4 & 15, 960 >> 8]);
		// The lower half of a byte is the first of its two digits.
		let mut one = [0; 32];
		one[3] = 0xa5;
		let made = digits(&one);
		assert_eq!((made[6], made[7]), (5, 10));
		// A digit that is made greater makes the check less: so some
		// check digit is less, and the chain of it cannot be made.
		let check = |digits: &[usize; CHAINS]| digits[64] + 16 * digits[65] + 256 * digits[66];
		assert_eq!(check(&made), 960 - 15);
		assert!(check(&most) < check(&made));
	}

	#[test]
	fn signature_signs() {
		// Each leaf of a key signs, and what it signs is checked by the
		// key, as all know it.
		let secret = key(1, 2);
		let public = secret.public();
		assert_eq!(public.height, 2);
		let message = [9; 32];
		for leaf in 0..4 {
			let signature = secret.sign(leaf, &message);
			assert_eq!(
				(signature.chains.len(), signature.beside.len()),
				(CHAINS, 2)
			);
			assert!(signature.verify(&public, &message), "leaf {}", leaf);
			assert_eq!(signature.root(&public.seed, &message), public.root);
			// Not another message, nor by another key.
			assert!(!signature.verify(&public, &[8; 32]));
			let other = Public {
				seed: [3; 16],
				..public
			};
			assert!(!signature.verify(&other, &message));
			// Nor with anything of it changed: the leaf, the value
			// made for it, a chain, a hash beside the way.
			let mut changed = signature.clone();
			changed.leaf ^= 1;
			assert!(!changed.verify(&public, &message));
			let mut changed = signature.clone();
			changed.randomizer[0] ^= 1;
			assert!(!changed.verify(&public, &message));
			for chain in [0, 31, 63, 64, 66] {
				let mut changed = signature.clone();
				changed.chains[chain][5] ^= 1;
				assert!(!changed.verify(&public, &message), "chain {}", chain);
			}
			let mut changed = signature.clone();
			changed.beside[1][0] ^= 1;
			assert!(!changed.verify(&public, &message));
		}
		// The same key, made again, is the same: and signs the same.
		let again = key(1, 2);
		assert_eq!(again.public(), public);
		assert_eq!(again.sign(3, &message), secret.sign(3, &message));
		assert_ne!(key(2, 2).public().root, public.root);
		assert_ne!(key(2, 2).public().seed, public.seed);
	}

	#[test]
	fn signature_shaped() {
		// A signature of another shape than the key's is none: a leaf
		// that the key has not, a way of another length.
		let secret = key(4, 1);
		let (public, message) = (secret.public(), [1; 32]);
		let signature = secret.sign(1, &message);
		assert!(signature.verify(&public, &message));
		let mut longer = signature.clone();
		longer.beside.push([0; 32]);
		assert!(!longer.verify(&public, &message));
		let mut beyond = signature.clone();
		beyond.leaf = 3;
		assert!(!beyond.verify(&public, &message));
		let mut fewer = signature.clone();
		fewer.chains.pop();
		assert!(!fewer.verify(&public, &message));
	}

	#[test]
	fn signature_chains() {
		// A chain is its steps one after another: so from a signature
		// a chain can be taken further along, which is a greater
		// digit, and the check digits are what stop that being a
		// signature of anything.
		let (seed, value) = ([5; 16], [6; 32]);
		let two = step(&seed, 3, 9, 1, &step(&seed, 3, 9, 0, &value));
		assert_ne!(two, step(&seed, 3, 9, 0, &step(&seed, 3, 9, 1, &value)));
		assert_ne!(step(&seed, 3, 9, 0, &value), step(&seed, 3, 10, 0, &value));
		assert_ne!(step(&seed, 3, 9, 0, &value), step(&seed, 4, 9, 0, &value));
		// The ends, taken in: each is in what they come to.
		let all = vec![[1; 32]; CHAINS];
		let whole = ends(&seed, 0, &all);
		for chain in [0, 30, 66] {
			let mut other = all.clone();
			other[chain][0] ^= 1;
			assert_ne!(ends(&seed, 0, &other), whole);
		}
		assert_ne!(ends(&seed, 1, &all), whole);
	}

	#[test]
	fn signature_hashes() {
		// What is signed is signed for one key and one leaf; a key's
		// hash is of all three parts of it; an entry is of the key, the
		// message and the leaf.
		let (seed, message) = ([5; 16], [6; 32]);
		let signed = digest(&seed, 1, &[7; 32], &message);
		assert_ne!(signed, digest(&seed, 2, &[7; 32], &message));
		assert_ne!(signed, digest(&[4; 16], 1, &[7; 32], &message));
		assert_ne!(signed, digest(&seed, 1, &[8; 32], &message));
		assert_ne!(signed, digest(&seed, 1, &[7; 32], &[5; 32]));
		let hash = key_hash(&[1; 32], &seed, 4);
		assert_ne!(hash, key_hash(&[2; 32], &seed, 4));
		assert_ne!(hash, key_hash(&[1; 32], &[4; 16], 4));
		assert_ne!(hash, key_hash(&[1; 32], &seed, 5));
		let public = Public {
			root: [1; 32],
			seed,
			height: 4,
		};
		assert_eq!(public.hash(), hash);
		let known = entry(&hash, &message, 3);
		assert_ne!(known, entry(&hash, &message, 4));
		assert_ne!(known, entry(&hash, &[5; 32], 3));
		assert_ne!(known, entry(&[0; 32], &message, 3));
	}

	#[test]
	#[should_panic(expected = "no key of that height")]
	fn signature_no_height() {
		Secret::new(&[1; 32], 0);
	}

	#[test]
	#[should_panic(expected = "a leaf that the key has not")]
	fn signature_no_leaf() {
		key(1, 1).sign(2, &[0; 32]);
	}

	#[test]
	#[should_panic(expected = "ends of another number")]
	fn signature_few_ends() {
		ends(&[0; 16], 0, &[[0; 32]; 3]);
	}

	#[test]
	#[should_panic(expected = "chains of another number")]
	fn signature_few_chains() {
		let secret = key(1, 1);
		let mut signature = secret.sign(0, &[0; 32]);
		signature.chains.pop();
		signature.one_time(&secret.public().seed, &[0; 32]);
	}
}
