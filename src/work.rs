//! The work of a header, as it is outside any proof: memory-hard, in
//! the way of Ethash, from a text that every node keeps.
//!
//! # The text
//!
//! The American King James Bible, as the gzip file
//! `resources/akjv.txt.gz`, used as it is: nothing is unpacked. It is
//! read in **windows** of 64 bytes, a block of BLAKE3: [`WINDOWS`] of
//! them, spread evenly from its first byte to its last, so that each
//! lies over the next and every byte is in one or two. A window is
//! picked by the low bits of a word, each as likely as another.
//!
//! # The items
//!
//! An item is made from its number and the text, and from no other
//! item: from a key that is the number, each of some steps picks a
//! window by the key and hashes it under the key, which gives the
//! next key. The item is the last two keys. A miner keeps a table of
//! them, which is the memory that the work is hard by: `2^24` items
//! at first, a gigabyte, and twice as many each epoch until there are
//! `2^29`. An item is the same in every epoch, so a table that grows
//! keeps what it has, and which table a header's work is of follows
//! from its height.
//!
//! # The work
//!
//! From a header's hash and a nonce, a seed; from the seed, a mix of
//! 32 words. Then some reads: each picks two items that lie together
//! and a window of the text itself, by the mix as it is, and mixes
//! them in. The mix is hashed, which the header holds; and that with
//! the seed is the result, which is held against a target.
//!
//! With the table a hash is a few compressions and some reads of
//! memory. Without it, each item read is made from the text: so to
//! check one header's work is some 32,000 compressions, tens of
//! milliseconds, and reads most of the text. No part of the text can
//! be left out by a node that checks.
//!
//! # What is ours
//!
//! The rules are the prototype's. What is hashed under which key is
//! as [`crate::hash`] has it: an item's first key is its number under
//! the domain's, and a window is picked by the key's second word,
//! where the number is.

use crate::blake3::keyed_chunk;
use crate::hash::{Digest, Domain, hash_in};

/// The text.
pub static TEXT: &[u8] = include_bytes!("../resources/akjv.txt.gz");

/// How many bytes a window is, and how many windows there are.
pub const WINDOW: usize = 64;
pub const WINDOWS: usize = 1 << 15;

// The file is the one that is expected, and its windows cover it.
const _: () = assert!(TEXT.len() == 1_291_059);
const _: () = assert!((TEXT.len() - WINDOW) / (WINDOWS - 1) < WINDOW);

/// How many words the mix is.
pub const MIX: usize = 32;

/// What a word is multiplied by where two are mixed: FNV's prime.
pub const PRIME: u32 = 0x0100_0193;

/// An item: sixteen words.
pub type Item = [u32; 16];

/// What the work goes by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
	/// How many steps an item is from its number.
	pub steps: u32,
	/// How many times the work reads: two items and a window each
	/// time.
	pub reads: u32,
	/// How many items the table has at first, and at the most, as
	/// powers of two.
	pub log_items: u32,
	pub log_most: u32,
	/// How many blocks an epoch is: the table is twice the size in
	/// each, until it is at its most.
	pub epoch: u32,
}

impl Params {
	/// What the chain goes by: a year to an epoch.
	pub const MAIN: Params = Params {
		steps: 254,
		reads: 64,
		log_items: 24,
		log_most: 29,
		epoch: 144 * 365,
	};

	/// How many items the table has at the height `height`, as a power
	/// of two.
	pub fn log_items_at(&self, height: u32) -> u32 {
		let grown = (height / self.epoch).min(self.log_most - self.log_items);
		self.log_items + grown
	}

	/// What picks a pair of items at the height `height`: the bits of
	/// a word that are which pair it is, of half as many pairs as
	/// there are items.
	pub fn mask_at(&self, height: u32) -> u32 {
		(1 << (self.log_items_at(height) - 1)) - 1
	}
}

/// The words of `bytes`, four bytes to a word.
fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	let mut words = bytes.chunks_exact(4).map(word);
	std::array::from_fn(|_| words.next().expect("so many words"))
}

/// The bytes of `words`.
fn bytes(words: &[u32]) -> Vec<u8> {
	words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Where the window `at` begins in the text.
fn begins(at: usize) -> usize {
	assert!(at < WINDOWS, "no such window");
	(at as u64 * (TEXT.len() - WINDOW) as u64 / (WINDOWS as u64 - 1)) as usize
}

/// The window `at` of the text: its bytes.
pub fn window_bytes(at: usize) -> &'static [u8] {
	&TEXT[begins(at)..][..WINDOW]
}

/// The window `at` of the text, as words.
pub fn window(at: usize) -> [u32; 16] {
	words(window_bytes(at))
}

/// The window that a word picks: by its low bits.
pub fn picked(word: u32) -> usize {
	word as usize & (WINDOWS - 1)
}

/// The key that the item of the number `index` begins from.
pub fn first(index: u32) -> [u32; 8] {
	[Domain::WorkItem as u32, index, 0, 0, 0, 0, 0, 0]
}

/// A step of an item: the key after `key`, which is the hash under it
/// of the window that its second word picks.
pub fn step(key: &[u32; 8]) -> [u32; 8] {
	let under: [u8; 32] = bytes(key).try_into().expect("eight words");
	let hash = keyed_chunk(&under, &[window_bytes(picked(key[1]))]).expect("a block");
	words(&hash)
}

/// The item of the number `index`, `steps` steps from it: the last
/// key, and the key before it.
pub fn item(steps: u32, index: u32) -> Item {
	assert!(steps > 0, "an item of no steps");
	let (mut before, mut key) = ([0; 8], first(index));
	for _ in 0..steps {
		(before, key) = (key, step(&key));
	}
	std::array::from_fn(|at| if at < 8 { key[at] } else { before[at - 8] })
}

/// Two words mixed: FNV's step.
pub fn fnv(a: u32, b: u32) -> u32 {
	a.wrapping_mul(PRIME) ^ b
}

/// What the work of the header whose hash is `header` begins from,
/// with the nonce `nonce`.
pub fn seed(header: &Digest, nonce: &Digest) -> [u32; 8] {
	words(&hash_in(Domain::WorkSeed, &[header, nonce]))
}

/// The mix that the work begins with: the seed, four times over.
pub fn begun(seed: &[u32; 8]) -> [u32; MIX] {
	std::array::from_fn(|at| seed[at % 8])
}

/// What the read of the number `read` picks, when the mix is `mix`:
/// the first of two items that lie together, among the pairs that
/// `mask` leaves, and a window.
pub fn picks(read: u32, seed: &[u32; 8], mix: &[u32; MIX], mask: u32) -> (u32, usize) {
	let pair = fnv(read ^ seed[0], mix[0]) & mask;
	(pair << 1, picked(fnv(read ^ seed[1], mix[16])))
}

/// The mix after a read: with the two items `items` and the window
/// `text` mixed into `mix`.
pub fn mixed(mix: &[u32; MIX], items: [&Item; 2], text: &[u32; 16]) -> [u32; MIX] {
	std::array::from_fn(|at| fnv(mix[at], items[at / 16][at % 16]) ^ text[at % 16])
}

/// What work comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Worked {
	/// The mix, hashed: which the header holds, so that whoever has
	/// no table can see at little cost that the result is the mix's.
	pub mix: Digest,
	/// What is held against the target.
	pub result: Digest,
}

/// What the mix `mix` comes to, of work that began from `seed`.
pub fn ended(mix: &[u32; MIX], seed: &[u32; 8]) -> Worked {
	let mix = hash_in(Domain::WorkMix, &[&bytes(mix)]);
	let result = hash_in(Domain::WorkResult, &[&mix, &bytes(seed)]);
	Worked { mix, result }
}

/// The id of the header whose work was done on `on` with the nonce
/// `nonce`, and mixed to `mix` ([`crate::header`]): its own mix is the
/// hash of that.
pub fn ended_id(on: &Digest, nonce: &Digest, mix: &[u32; MIX]) -> Digest {
	let mixed = hash_in(Domain::WorkMix, &[&bytes(mix)]);
	hash_in(Domain::Header, &[on, nonce, &mixed])
}

/// The result that the work of a header would have, if the mix that
/// the header holds, `mix`, were what its work came to: two hashes,
/// and no work. A header whose result by this does not meet its
/// target is not worth doing the work again for.
pub fn claimed(on: &Digest, nonce: &Digest, mix: &Digest) -> Digest {
	hash_in(Domain::WorkResult, &[mix, &bytes(&seed(on, nonce))])
}

/// The mix that work comes to from `seed`, with `reads` reads among
/// the pairs that `mask` leaves, when `item` gives each item by its
/// number: from a table, or from the text.
pub fn mixing(
	reads: u32,
	mask: u32,
	seed: &[u32; 8],
	mut item: impl FnMut(u32) -> Item,
) -> [u32; MIX] {
	let mut mix = begun(seed);
	for read in 0..reads {
		let (index, at) = picks(read, seed, &mix, mask);
		let (first, second) = (item(index), item(index + 1));
		mix = mixed(&mix, [&first, &second], &window(at));
	}
	mix
}

/// The work of the header whose hash is `header`, at the height
/// `height`, with the nonce `nonce`: with no table, each item made
/// from the text.
pub fn work(params: &Params, height: u32, header: &Digest, nonce: &Digest) -> Worked {
	let seed = seed(header, nonce);
	let mask = params.mask_at(height);
	let mix = mixing(params.reads, mask, &seed, |index| item(params.steps, index));
	ended(&mix, &seed)
}

/// The result of the work, if `mix` is what a header's work came to:
/// which is then to be held against the header's target.
pub fn checked(
	params: &Params,
	height: u32,
	header: &Digest,
	nonce: &Digest,
	mix: &Digest,
) -> Option<Digest> {
	let worked = work(params, height, header, nonce);
	(worked.mix == *mix).then_some(worked.result)
}

#[cfg(test)]
mod test {
	use crate::hash::{Domain, hash_in, hash_numbered};
	use crate::work::{
		Item, MIX, PRIME, Params, TEXT, WINDOW, WINDOWS, begins, begun, bytes, checked, claimed,
		ended, first, fnv, item, mixed, mixing, picked, picks, seed, step, window, window_bytes,
		work,
	};

	/// Work that is quick: few steps, few reads, a small table.
	const SMALL: Params = Params {
		steps: 5,
		reads: 3,
		log_items: 6,
		log_most: 8,
		epoch: 10,
	};

	#[test]
	fn work_windows() {
		// The windows go from the first byte of the text to the last,
		// each over the next: so every byte is in one.
		assert_eq!(window_bytes(0), &TEXT[..WINDOW]);
		assert_eq!(window_bytes(WINDOWS - 1), &TEXT[TEXT.len() - WINDOW..]);
		for at in 1..WINDOWS {
			let moved = begins(at) - begins(at - 1);
			assert!(moved > 0 && moved < WINDOW, "window {}", at);
		}
		// As words, the lowest byte first: and a word picks by its low
		// bits.
		assert_eq!(window(7)[0].to_le_bytes(), window_bytes(7)[..4]);
		assert_eq!(bytes(&window(7)), window_bytes(7));
		assert_eq!((picked(0x1234_8005), picked(0xffff_ffff)), (5, WINDOWS - 1));
	}

	#[test]
	#[should_panic(expected = "no such window")]
	fn work_no_window() {
		window_bytes(WINDOWS);
	}

	#[test]
	fn work_items() {
		// The first step is the numbered hash, in the items' domain, of
		// the window that the number picks.
		let index = 0x0003_8011;
		let key = step(&first(index));
		let numbered = hash_numbered(Domain::WorkItem, [index, 0, 0], &[window_bytes(0x11)]);
		assert_eq!(bytes(&key), numbered);
		// An item is the last two keys.
		let second = step(&key);
		let third = step(&second);
		let made = item(3, index);
		assert_eq!((&made[..8], &made[8..]), (&third[..], &second[..]));
		// One step is the first key after its step, and the first key.
		let one = item(1, index);
		assert_eq!((&one[..8], &one[8..]), (&key[..], &first(index)[..]));
		// Another number, or another count of steps, is another item.
		assert_ne!(item(3, index + 1), made);
		assert_ne!(item(4, index)[..8], made[..8]);
	}

	#[test]
	#[should_panic(expected = "an item of no steps")]
	fn work_no_steps() {
		item(0, 1);
	}

	#[test]
	fn work_table() {
		// The table is twice the size each epoch, until it is at its
		// most: and a pair is picked among half as many as its items.
		let sizes: Vec<u32> = [0, 9, 10, 19, 20, 25, 1000]
			.map(|height| SMALL.log_items_at(height))
			.to_vec();
		assert_eq!(sizes, [6, 6, 7, 7, 8, 8, 8]);
		assert_eq!((SMALL.mask_at(0), SMALL.mask_at(20)), (31, 127));
		let main = Params::MAIN;
		assert_eq!(
			(
				main.log_items_at(0),
				main.log_items_at(52_559),
				main.log_items_at(52_560)
			),
			(24, 24, 25)
		);
		assert_eq!(main.log_items_at(u32::MAX), 29);
		assert_eq!(main.mask_at(0), (1 << 23) - 1);
	}

	#[test]
	fn work_mixing() {
		assert_eq!(fnv(3, 5), (3 * PRIME) ^ 5);
		assert_eq!(fnv(0xffff_ffff, 0), PRIME.wrapping_neg());
		// The mix begins as the seed, four times.
		let seed = seed(&[1; 32], &[2; 32]);
		let mix = begun(&seed);
		assert_eq!((mix[0], mix[9], mix[31]), (seed[0], seed[1], seed[7]));
		// A read picks an even item within the table, and a window.
		let (index, at) = picks(2, &seed, &mix, 31);
		assert_eq!(index, (fnv(2 ^ seed[0], mix[0]) & 31) * 2);
		assert_eq!(at, picked(fnv(2 ^ seed[1], mix[16])));
		assert!(index % 2 == 0 && index < 64);
		// Each word of the mix takes in a word of the two items, and
		// a word of the window.
		let (a, b): (Item, Item) = (item(2, 4), item(2, 5));
		let text = window(9);
		let after = mixed(&mix, [&a, &b], &text);
		assert_eq!(after[3], fnv(mix[3], a[3]) ^ text[3]);
		assert_eq!(after[20], fnv(mix[20], b[4]) ^ text[4]);
		// The reads, one after another, each by the mix as it is.
		let mut read = Vec::new();
		let whole = mixing(2, 31, &seed, |index| {
			read.push(index);
			item(SMALL.steps, index)
		});
		let (first, at) = picks(0, &seed, &mix, 31);
		let made = |index: u32| item(SMALL.steps, index);
		let once = mixed(&mix, [&made(first), &made(first + 1)], &window(at));
		let (second, at) = picks(1, &seed, &once, 31);
		let twice = mixed(&once, [&made(second), &made(second + 1)], &window(at));
		assert_eq!(whole, twice);
		assert_eq!(read, [first, first + 1, second, second + 1]);
		assert_eq!(whole.len(), MIX);
	}

	#[test]
	fn work_worked() {
		// The whole of it: the mix hashed, and that hashed with the
		// seed.
		let (header, nonce) = ([7; 32], [9; 32]);
		let worked = work(&SMALL, 3, &header, &nonce);
		let began = seed(&header, &nonce);
		assert_eq!(bytes(&began), hash_in(Domain::WorkSeed, &[&header, &nonce]));
		let mix = mixing(SMALL.reads, 31, &began, |index| item(SMALL.steps, index));
		assert_eq!(worked, ended(&mix, &began));
		assert_eq!(worked.mix, hash_in(Domain::WorkMix, &[&bytes(&mix)]));
		assert_eq!(
			worked.result,
			hash_in(Domain::WorkResult, &[&worked.mix, &bytes(&began)])
		);
		// It is of that header, that nonce, and the table of that
		// height.
		assert_ne!(work(&SMALL, 3, &[8; 32], &nonce), worked);
		assert_ne!(work(&SMALL, 3, &header, &[8; 32]), worked);
		assert_eq!(work(&SMALL, 9, &header, &nonce), worked);
		// A header's mix is checked by doing the work: and one that is
		// not the work's is no mix.
		assert_eq!(
			checked(&SMALL, 3, &header, &nonce, &worked.mix),
			Some(worked.result)
		);
		assert_eq!(checked(&SMALL, 3, &header, &nonce, &[0; 32]), None);
		// What a mix is claimed to come to is what it does, with no
		// work done.
		assert_eq!(claimed(&header, &nonce, &worked.mix), worked.result);
		assert_ne!(claimed(&header, &nonce, &[0; 32]), worked.result);
	}

	#[test]
	fn work_pinned() {
		// What the work is, held to: a change to any rule of it is a
		// change here.
		let worked = work(&SMALL, 25, &[7; 32], &[9; 32]);
		let hex = |bytes: &[u8]| {
			bytes
				.iter()
				.map(|byte| format!("{:02x}", byte))
				.collect::<String>()
		};
		assert_eq!(hex(&worked.mix[..8]), "cee305c4c7cbf673");
		assert_eq!(hex(&worked.result[..8]), "cc25133c9b2ca8a1");
	}

	#[test]
	#[ignore = "slow: a header's work as the chain has it"]
	fn work_main() {
		let worked = work(&Params::MAIN, 0, &[7; 32], &[9; 32]);
		assert_eq!(
			checked(&Params::MAIN, 0, &[7; 32], &[9; 32], &worked.mix),
			Some(worked.result)
		);
	}
}
