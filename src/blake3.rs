//! The BLAKE3 hash function, after the reference implementation of its
//! specification: the hash of some bytes, the hash of them under a key, and
//! the derivation of a key from a context and some key material.
//!
//! The input is cut into chunks of 1,024 bytes, each hashed 64 bytes at a
//! time into a chaining value. The chaining values are the leaves of a
//! binary tree, joined in pairs up to the root, and the output is read from
//! the root.

/// The length of a hash, in bytes.
pub const OUT_LEN: usize = 32;
/// The length of a key, in bytes.
pub const KEY_LEN: usize = 32;

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

// What a compression is of, told to it in its flags.
pub(crate) const CHUNK_START: u32 = 1 << 0;
pub(crate) const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
pub(crate) const ROOT: u32 = 1 << 3;
pub(crate) const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

/// The key of the plain hash, which has none of its own.
pub(crate) const IV: [u32; 8] = [
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

/// Where each word of the message goes for the next round.
pub(crate) const MSG_PERMUTATION: [usize; 16] =
	[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// The most chaining values that wait to be joined at once: one for each
/// level of a tree over 2^64 bytes of 1,024 byte chunks.
const MAX_DEPTH: usize = 54;

/// The hash of `input`.
pub fn hash(input: &[u8]) -> [u8; OUT_LEN] {
	let mut hasher = Hasher::new();
	hasher.update(input);
	hasher.finalize()
}

/// The hash of `input` under `key`.
pub fn keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> [u8; OUT_LEN] {
	let mut hasher = Hasher::new_keyed(key);
	hasher.update(input);
	hasher.finalize()
}

/// A key derived from `material` for the use that `context` names. The
/// context should be fixed in the program, and unique to the one use.
pub fn derive_key(context: &str, material: &[u8]) -> [u8; OUT_LEN] {
	let mut hasher = Hasher::new_derive_key(context);
	hasher.update(material);
	hasher.finalize()
}

/// The quarter round: mixes two words of the message into four of the state.
#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
	state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
	state[d] = (state[d] ^ state[a]).rotate_right(16);
	state[c] = state[c].wrapping_add(state[d]);
	state[b] = (state[b] ^ state[c]).rotate_right(12);
	state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
	state[d] = (state[d] ^ state[a]).rotate_right(8);
	state[c] = state[c].wrapping_add(state[d]);
	state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline(always)]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
	// The columns.
	g(state, 0, 4, 8, 12, m[0], m[1]);
	g(state, 1, 5, 9, 13, m[2], m[3]);
	g(state, 2, 6, 10, 14, m[4], m[5]);
	g(state, 3, 7, 11, 15, m[6], m[7]);
	// The diagonals.
	g(state, 0, 5, 10, 15, m[8], m[9]);
	g(state, 1, 6, 11, 12, m[10], m[11]);
	g(state, 2, 7, 8, 13, m[12], m[13]);
	g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
	let mut permuted = [0; 16];
	for (word, &from) in permuted.iter_mut().zip(&MSG_PERMUTATION) {
		*word = m[from];
	}
	*m = permuted;
}

/// The compression function: seven rounds over the chaining value `cv` and
/// one block of the message. The first eight words of what it returns are
/// the next chaining value; all sixteen are a block of output.
pub(crate) fn compress(
	cv: &[u32; 8],
	block: &[u32; 16],
	counter: u64,
	block_len: u32,
	flags: u32,
) -> [u32; 16] {
	let mut state = [
		cv[0],
		cv[1],
		cv[2],
		cv[3],
		cv[4],
		cv[5],
		cv[6],
		cv[7],
		IV[0],
		IV[1],
		IV[2],
		IV[3],
		counter as u32,
		(counter >> 32) as u32,
		block_len,
		flags,
	];
	let mut block = *block;
	for _ in 0..6 {
		round(&mut state, &block);
		permute(&mut block);
	}
	round(&mut state, &block);
	for i in 0..8 {
		state[i] ^= state[i + 8];
		state[i + 8] ^= cv[i];
	}
	state
}

/// The chaining value in what a compression returned.
fn first_8(state: [u32; 16]) -> [u32; 8] {
	let mut cv = [0; 8];
	cv.copy_from_slice(&state[..8]);
	cv
}

/// Fills `words` from `bytes`, four to a word, least byte first.
fn words(bytes: &[u8], words: &mut [u32]) {
	for (word, four) in words.iter_mut().zip(bytes.chunks_exact(4)) {
		*word = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	}
}

/// A compression not yet done: the last of a chunk, or the joining of two
/// nodes. It is kept undone because it is done in one way for a node within
/// the tree and in another for the root, and which this is is not known
/// until the input has ended.
struct Output {
	cv: [u32; 8],
	block: [u32; 16],
	counter: u64,
	block_len: u32,
	flags: u32,
}

impl Output {
	/// The chaining value of this, as a node within the tree.
	fn chaining_value(&self) -> [u32; 8] {
		first_8(compress(
			&self.cv,
			&self.block,
			self.counter,
			self.block_len,
			self.flags,
		))
	}

	/// Fills `out` with the output of this, as the root of the tree.
	fn root_bytes(&self, out: &mut [u8]) {
		// A block of output for each count, for as long as is asked.
		for (counter, out_block) in out.chunks_mut(BLOCK_LEN).enumerate() {
			let flags = self.flags | ROOT;
			let state = compress(&self.cv, &self.block, counter as u64, self.block_len, flags);
			for (word, four) in state.iter().zip(out_block.chunks_mut(4)) {
				four.copy_from_slice(&word.to_le_bytes()[..four.len()]);
			}
		}
	}
}

/// The chunk being hashed. Its last block is kept back, as that block is
/// compressed in a way of its own (see `Output`).
#[derive(Clone)]
struct Chunk {
	cv: [u32; 8],
	/// Which chunk of the input this is.
	counter: u64,
	block: [u8; BLOCK_LEN],
	block_len: usize,
	/// How many blocks of this chunk have been compressed.
	blocks: usize,
	flags: u32,
}

impl Chunk {
	fn new(key: &[u32; 8], counter: u64, flags: u32) -> Self {
		Self {
			cv: *key,
			counter,
			block: [0; BLOCK_LEN],
			block_len: 0,
			blocks: 0,
			flags,
		}
	}

	/// How many bytes of input are in this chunk.
	fn len(&self) -> usize {
		BLOCK_LEN * self.blocks + self.block_len
	}

	fn start_flag(&self) -> u32 {
		if self.blocks == 0 { CHUNK_START } else { 0 }
	}

	/// Takes `input` into this chunk, which must have room for it.
	fn update(&mut self, mut input: &[u8]) {
		while !input.is_empty() {
			// A full block is compressed only once there is more input, as
			// until then it may be the last of the chunk.
			if self.block_len == BLOCK_LEN {
				let mut block = [0; 16];
				words(&self.block, &mut block);
				let flags = self.flags | self.start_flag();
				let state = compress(&self.cv, &block, self.counter, BLOCK_LEN as u32, flags);
				self.cv = first_8(state);
				self.blocks += 1;
				self.block = [0; BLOCK_LEN];
				self.block_len = 0;
			}
			let take = (BLOCK_LEN - self.block_len).min(input.len());
			self.block[self.block_len..][..take].copy_from_slice(&input[..take]);
			self.block_len += take;
			input = &input[take..];
		}
	}

	/// The compression of the last block of this chunk.
	fn output(&self) -> Output {
		let mut block = [0; 16];
		words(&self.block, &mut block);
		Output {
			cv: self.cv,
			block,
			counter: self.counter,
			block_len: self.block_len as u32,
			flags: self.flags | self.start_flag() | CHUNK_END,
		}
	}
}

/// The keyed hash of `parts`, one after another, which together are no
/// more than a chunk: what a [`Hasher`] gives for them, without the
/// tree that it keeps for input of any length. There is nothing if
/// they are more than a chunk.
pub(crate) fn keyed_chunk(key: &[u8; KEY_LEN], parts: &[&[u8]]) -> Option<[u8; OUT_LEN]> {
	let len: usize = parts.iter().map(|part| part.len()).sum();
	if len > CHUNK_LEN {
		return None;
	}
	let mut key_words = [0; 8];
	words(key, &mut key_words);
	let mut chunk = Chunk::new(&key_words, 0, KEYED_HASH);
	for part in parts {
		chunk.update(part);
	}
	let mut hash = [0; OUT_LEN];
	chunk.output().root_bytes(&mut hash);
	Some(hash)
}

/// The joining of the nodes whose chaining values are `left` and `right`.
fn parent_output(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> Output {
	let mut block = [0; 16];
	block[..8].copy_from_slice(left);
	block[8..].copy_from_slice(right);
	Output {
		cv: *key,
		block,
		counter: 0,
		block_len: BLOCK_LEN as u32,
		flags: PARENT | flags,
	}
}

/// A hash in the making, for input that comes in pieces: any number of
/// calls to `update`, then `finalize`.
#[derive(Clone)]
pub struct Hasher {
	chunk: Chunk,
	key: [u32; 8],
	/// The chaining values of the subtrees that are complete and wait for
	/// what is to their right, the greatest subtree first.
	stack: [[u32; 8]; MAX_DEPTH],
	stack_len: usize,
	flags: u32,
}

impl Hasher {
	fn with(key: [u32; 8], flags: u32) -> Self {
		Self {
			chunk: Chunk::new(&key, 0, flags),
			key,
			stack: [[0; 8]; MAX_DEPTH],
			stack_len: 0,
			flags,
		}
	}

	/// A hasher for the plain hash.
	pub fn new() -> Self {
		Self::with(IV, 0)
	}

	/// A hasher for the hash under `key`.
	pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
		let mut key_words = [0; 8];
		words(key, &mut key_words);
		Self::with(key_words, KEYED_HASH)
	}

	/// A hasher that derives a key for the use that `context` names from
	/// the key material it is given.
	pub fn new_derive_key(context: &str) -> Self {
		let mut hasher = Self::with(IV, DERIVE_KEY_CONTEXT);
		hasher.update(context.as_bytes());
		let mut key_words = [0; 8];
		words(&hasher.finalize(), &mut key_words);
		Self::with(key_words, DERIVE_KEY_MATERIAL)
	}

	/// Adds the chaining value of a complete chunk to the tree, where
	/// `chunks` is the number of chunks so far, with this one.
	fn push_chunk(&mut self, mut cv: [u32; 8], mut chunks: u64) {
		// Each zero that ends the count is a subtree this chunk completes:
		// it is joined with the one that waits to its left.
		while chunks & 1 == 0 {
			self.stack_len -= 1;
			let left = &self.stack[self.stack_len];
			cv = parent_output(left, &cv, &self.key, self.flags).chaining_value();
			chunks >>= 1;
		}
		self.stack[self.stack_len] = cv;
		self.stack_len += 1;
	}

	/// Adds `input` to what is hashed.
	pub fn update(&mut self, mut input: &[u8]) -> &mut Self {
		while !input.is_empty() {
			// A full chunk is finished only once there is more input, as
			// until then it may be the root.
			if self.chunk.len() == CHUNK_LEN {
				let cv = self.chunk.output().chaining_value();
				let chunks = self.chunk.counter + 1;
				self.push_chunk(cv, chunks);
				self.chunk = Chunk::new(&self.key, chunks, self.flags);
			}
			let take = (CHUNK_LEN - self.chunk.len()).min(input.len());
			self.chunk.update(&input[..take]);
			input = &input[take..];
		}
		self
	}

	/// The root of the tree over all the input so far.
	fn root(&self) -> Output {
		// The chunk in hand is joined with each subtree that waits, the
		// least first.
		let mut output = self.chunk.output();
		for left in self.stack[..self.stack_len].iter().rev() {
			output = parent_output(left, &output.chaining_value(), &self.key, self.flags);
		}
		output
	}

	/// The hash of the input so far. The hasher is not changed, and may be
	/// given more.
	pub fn finalize(&self) -> [u8; OUT_LEN] {
		let mut hash = [0; OUT_LEN];
		self.root().root_bytes(&mut hash);
		hash
	}

	/// Fills `out` with output of any length for the input so far. The
	/// first 32 bytes of it are the hash.
	pub fn finalize_xof(&self, out: &mut [u8]) {
		self.root().root_bytes(out);
	}
}

impl Default for Hasher {
	fn default() -> Self {
		Self::new()
	}
}

#[cfg(test)]
mod test {
	use crate::blake3::{Hasher, KEY_LEN, OUT_LEN, derive_key, hash, keyed_hash};

	/// The official test vectors: see the head of the file.
	const VECTORS: &str = include_str!("../testdata/blake3_vectors.txt");
	const KEY: &[u8; KEY_LEN] = b"whats the Elvish word for friend";
	const CONTEXT: &str = "BLAKE3 2019-12-27 16:29:52 test vectors context";

	/// The input of the test vectors, to a length of `len`.
	fn input(len: usize) -> Vec<u8> {
		(0..len).map(|i| (i % 251) as u8).collect()
	}

	fn hex(bytes: &[u8]) -> String {
		bytes.iter().map(|byte| format!("{:02x}", byte)).collect()
	}

	/// The extended output of `hasher`, of as many bytes as `expected` has.
	fn xof(hasher: &Hasher, expected: &str) -> String {
		let mut out = vec![0; expected.len() / 2];
		hasher.finalize_xof(&mut out);
		hex(&out)
	}

	#[test]
	fn blake3_default() {
		// A hasher that is made with nothing said is one of no key.
		let mut hasher = Hasher::default();
		hasher.update(b"abc");
		assert_eq!(hasher.finalize(), hash(b"abc"));
	}

	#[test]
	fn blake3_empty() {
		assert_eq!(
			hex(&hash(b"")),
			"af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
		);
	}

	#[test]
	fn blake3_vectors() {
		let mut cases = 0;
		for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
			let fields: Vec<&str> = line.split(' ').collect();
			assert_eq!(fields.len(), 4, "{}", line);
			let input = input(fields[0].parse().unwrap());
			let len = input.len();

			// Each mode, at its usual length and at the length of the vector.
			assert_eq!(
				hex(&hash(&input)),
				fields[1][..2 * OUT_LEN],
				"hash of {}",
				len
			);
			let mut hasher = Hasher::new();
			hasher.update(&input);
			assert_eq!(xof(&hasher, fields[1]), fields[1], "hash of {}", len);

			let keyed = keyed_hash(KEY, &input);
			assert_eq!(
				hex(&keyed),
				fields[2][..2 * OUT_LEN],
				"keyed hash of {}",
				len
			);
			let mut hasher = Hasher::new_keyed(KEY);
			hasher.update(&input);
			assert_eq!(xof(&hasher, fields[2]), fields[2], "keyed hash of {}", len);

			let derived = derive_key(CONTEXT, &input);
			assert_eq!(
				hex(&derived),
				fields[3][..2 * OUT_LEN],
				"derive key of {}",
				len
			);
			let mut hasher = Hasher::new_derive_key(CONTEXT);
			hasher.update(&input);
			assert_eq!(xof(&hasher, fields[3]), fields[3], "derive key of {}", len);

			cases += 1;
		}
		assert_eq!(cases, 35);
	}

	#[test]
	fn blake3_pieces() {
		// However the input is cut up, the hash is that of the whole.
		for len in [0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3073, 8193, 31744] {
			let input = input(len);
			let whole = hash(&input);
			for piece in [1, 3, 63, 64, 65, 1000, 1024, 1025, 4096] {
				let mut hasher = Hasher::new();
				for part in input.chunks(piece) {
					hasher.update(part);
				}
				assert_eq!(hasher.finalize(), whole, "{} in pieces of {}", len, piece);
			}
		}
	}

	#[test]
	fn blake3_finalize_continues() {
		// A hasher that has been asked for its hash may be given more.
		let input = input(5000);
		let mut hasher = Hasher::new();
		hasher.update(&input[..1024]);
		assert_eq!(hasher.finalize(), hash(&input[..1024]));
		hasher.update(&input[1024..]);
		assert_eq!(hasher.finalize(), hash(&input));
		assert_eq!(hasher.finalize(), hash(&input));
	}

	#[test]
	fn blake3_xof_lengths() {
		// A shorter output is the start of a longer one.
		let mut hasher = Hasher::new();
		hasher.update(b"tabminer");
		let mut long = [0; 200];
		hasher.finalize_xof(&mut long);
		for len in [0, 1, 31, 32, 33, 64, 65, 128, 199] {
			let mut short = vec![0; len];
			hasher.finalize_xof(&mut short);
			assert_eq!(short, long[..len]);
		}
		assert_eq!(hasher.finalize(), long[..OUT_LEN]);
	}

	#[test]
	fn blake3_modes_differ() {
		let plain = hash(b"tabminer");
		let keyed = keyed_hash(KEY, b"tabminer");
		let derived = derive_key(CONTEXT, b"tabminer");
		assert_ne!(plain, keyed);
		assert_ne!(plain, derived);
		assert_ne!(keyed, derived);
		assert_ne!(keyed, keyed_hash(&[0; KEY_LEN], b"tabminer"));
		assert_ne!(derived, derive_key("another context", b"tabminer"));
	}
}
