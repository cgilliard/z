//! The compression table: a table whose every row is one use of
//! BLAKE3's compression function, done for whoever asks
//! ([`crate::ask`]). It is the one table of a block's proof that has
//! the compression's constraints: every other table that wants
//! something hashed asks this one, a block at a time.
//!
//! # A row
//!
//! A chaining value, a block of sixteen words, how many bytes of the
//! block are hashed, and BLAKE3's flags: and the first eight words of
//! what the compression gives for them ([`crate::circuit::compress`]).
//! The counter is nothing: all that a proof hashes is less than a
//! chunk. The row receives the list that says so. It holds whoever
//! sent that list to nothing else: what the chaining value is to be,
//! and what flags, is for whoever asks.
//!
//! # A row that is not in use
//!
//! Its kind is nothing, and so is all that goes in; and what comes out,
//! which a compression of nothing still is something, is sent as
//! nothing. So its list is nothing, and the bus does not count it.
//!
//! # A hash
//!
//! A hash of some bytes, in a domain ([`crate::hash`]), is a
//! compression for each 64 bytes of them: the first from the domain's
//! key, each after it from what the one before gave ([`hashed`]).

use crate::ask::{self, COMPRESSION};
use crate::blake3::{self, CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic, compress};
use crate::field::F;
use crate::hash::{Digest, Domain};

/// How many bytes are hashed as one chunk, at the most.
const CHUNK: usize = 1024;

/// One compression: what goes in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Call {
	pub cv: [u32; 8],
	pub block: [u32; 16],
	/// How many bytes of the block are hashed.
	pub len: u32,
	pub flags: u32,
}

impl Call {
	/// What it gives: the first eight words.
	pub fn given(&self) -> [u32; 8] {
		let out = blake3::compress(&self.cv, &self.block, 0, self.len, self.flags);
		std::array::from_fn(|at| out[at])
	}

	/// The list that says it, as it is on the bus: an element for each
	/// part ([`ask::compression`]).
	pub fn said(&self) -> Vec<F> {
		let head = [COMPRESSION, self.len, self.flags];
		let words = head.iter().chain(&self.cv).chain(&self.block);
		let all: Vec<u32> = words.copied().chain(self.given()).collect();
		// The head is three words; the rest are four to an element.
		let element = |words: &[u32]| {
			let whole = words.iter().rev();
			F(whole.fold(0, |whole, word| whole << 32 | u128::from(*word)))
		};
		let rest = all[3..].chunks_exact(4).map(element);
		std::iter::once(element(&all[..3])).chain(rest).collect()
	}
}

/// What a row computes, as it is run: the parts that its list names.
struct Row<V> {
	/// The kind, and after it the length and the flags.
	kind: V,
	cv: [V; 8],
	block: [V; 16],
	/// What the compression gives, or nothing.
	given: [V; 8],
}

/// A row, written once.
fn row<C: Ctx>(c: &mut C) -> Row<C::V> {
	let (kind, len, flags) = (c.free(), c.free(), c.free());
	let cv: [C::V; 8] = std::array::from_fn(|_| c.free());
	let block: [C::V; 16] = std::array::from_fn(|_| c.free());
	// Whether the row is in use, as a word that is all ones or nothing:
	// it is one bit in every place, and the bit is the kind's.
	let on = c.free();
	let turned = c.rotr(&on, 1);
	let uneven = c.xor(&on, &turned);
	c.zero(&uneven);
	let (is, is_not) = (c.constant(COMPRESSION), c.constant(!COMPRESSION));
	c.disjoint(&kind, &is_not);
	let differs = c.xor(&kind, &on);
	c.disjoint(&differs, &is);
	// A row that is not in use has nothing going in.
	let ones = c.constant(!0);
	let off = c.xor(&on, &ones);
	for word in [&len, &flags].into_iter().chain(&cv).chain(&block) {
		c.disjoint(word, &off);
	}
	let nothing = c.constant(0);
	let out = compress(c, &cv, &block, &[nothing.clone(), nothing, len, flags]);
	// And what comes out of it is said as nothing.
	let given = std::array::from_fn(|at| c.and(&out[at], &on));
	Row {
		kind,
		cv,
		block,
		given,
	}
}

/// The compression table's circuit.
pub fn circuit() -> Circuit {
	let mut symbolic = Symbolic::new();
	let made = row(&mut symbolic);
	let four = |symbolic: &Symbolic, first: &_| Sum::of(Source::Row, symbolic.place(first), 4);
	let head = Sum::of(Source::Row, symbolic.place(&made.kind), 3);
	let cv = [0, 4].map(|at| four(&symbolic, &made.cv[at]));
	let block = [0, 4, 8, 12].map(|at| four(&symbolic, &made.block[at]));
	let given = [0, 4].map(|at| four(&symbolic, &made.given[at]));
	symbolic.receive(ask::compression(head, cv, block, given));
	symbolic.finish(0, 0)
}

/// The compressions that are asked for in a proof, as they are
/// gathered: each is a row of the table.
#[derive(Clone, Debug, Default)]
pub struct Compressions {
	calls: Vec<Call>,
	/// The fewest rows that the table is to have, as a power of two.
	least: usize,
}

impl Compressions {
	pub fn new() -> Self {
		Self::default()
	}

	/// How many there are.
	pub fn len(&self) -> usize {
		self.calls.len()
	}

	/// Whether there are none.
	pub fn is_empty(&self) -> bool {
		self.calls.is_empty()
	}

	/// One more: what it gives is given.
	pub fn push(&mut self, call: Call) -> [u32; 8] {
		self.calls.push(call);
		call.given()
	}

	/// The hash of `data` in `domain`, a compression at a time
	/// ([`hashed`]).
	pub fn hash(&mut self, domain: Domain, data: &[u8]) -> Digest {
		let (calls, digest) = hashed(domain, data);
		self.calls.extend(calls);
		digest
	}

	/// What the compression at `at`, of those gathered, gives.
	pub fn given(&self, at: usize) -> [u32; 8] {
		self.calls[at].given()
	}

	/// The hash of `data` in `domain`, numbered by `numbers`
	/// ([`crate::hash::hash_numbered`]), a compression at a time.
	pub fn hash_numbered(&mut self, domain: Domain, numbers: [u32; 3], data: &[u8]) -> Digest {
		let key = [
			domain as u32,
			numbers[0],
			numbers[1],
			numbers[2],
			0,
			0,
			0,
			0,
		];
		let (calls, digest) = hashed_under(key, data);
		self.calls.extend(calls);
		digest
	}

	/// Puts the compressions of `other` with these: one table then
	/// does both.
	pub fn append(&mut self, other: &Compressions) {
		self.calls.extend_from_slice(&other.calls);
	}

	/// Has the table be of `2^log_rows` rows at the least.
	pub fn at_least(&mut self, log_rows: usize) {
		self.least = log_rows;
	}

	/// How many rows the table has, as a power of two: with rows that
	/// are not in use to fill it out.
	pub fn log_rows(&self) -> usize {
		let needed = self.calls.len().next_power_of_two().trailing_zeros() as usize;
		needed.max(self.least)
	}

	/// The rows of the table.
	pub fn rows(&self, circuit: &Circuit) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let mut words = vec![0u32; cols << self.log_rows()];
		let idle = Call::default();
		for (at, made) in words.chunks_exact_mut(cols).enumerate() {
			let call = self.calls.get(at);
			let (kind, on) = call.map_or((0, 0), |_| (COMPRESSION, !0));
			let call = call.unwrap_or(&idle);
			let mut free = vec![kind, call.len, call.flags];
			free.extend(call.cv.iter().chain(&call.block));
			free.push(on);
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			row(&mut concrete);
			made[..concrete.words.len()].copy_from_slice(&concrete.words);
		}
		words
	}
}

/// The hash of `data` in `domain`, as the compressions that make it,
/// in order: and the hash, which is what [`crate::hash::hash_in`]
/// gives. The bytes are no more than a chunk.
pub fn hashed(domain: Domain, data: &[u8]) -> (Vec<Call>, Digest) {
	hashed_under([domain as u32, 0, 0, 0, 0, 0, 0, 0], data)
}

/// The same, under the key whose words are `key`.
pub fn hashed_under(key: [u32; 8], data: &[u8]) -> (Vec<Call>, Digest) {
	assert!(data.len() <= CHUNK, "more than is hashed as one chunk");
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	let mut cv = key;
	// Nothing at all is still a block: of no bytes.
	let blocks = data.len().div_ceil(64).max(1);
	let mut calls = Vec::with_capacity(blocks);
	for at in 0..blocks {
		let bytes = &data[(64 * at).min(data.len())..(64 * (at + 1)).min(data.len())];
		let mut whole = [0u8; 64];
		whole[..bytes.len()].copy_from_slice(bytes);
		let mut flags = KEYED_HASH;
		if at == 0 {
			flags |= CHUNK_START;
		}
		if at + 1 == blocks {
			flags |= CHUNK_END | ROOT;
		}
		let call = Call {
			cv,
			block: std::array::from_fn(|at| word(&whole[4 * at..])),
			len: bytes.len() as u32,
			flags,
		};
		cv = call.given();
		calls.push(call);
	}
	let mut digest = [0; 32];
	for (four, word) in digest.chunks_exact_mut(4).zip(cv) {
		four.copy_from_slice(&word.to_le_bytes());
	}
	(calls, digest)
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, prove, verify};
	use crate::ask::{self, COMPRESSION};
	use crate::circuit::{Circuit, Ctx, Source, Sum, Symbolic, Table, balanced};
	use crate::commit::Params;
	use crate::compression::{Call, Compressions, circuit, hashed};
	use crate::hash::{Domain, hash_in};
	use crate::random::Rng;
	use crate::transcript::Transcript;
	use std::sync::OnceLock;

	/// The circuit, made once for all the tests.
	fn shared() -> &'static Circuit {
		static CIRCUIT: OnceLock<Circuit> = OnceLock::new();
		CIRCUIT.get_or_init(circuit)
	}

	/// A table of the compressions, kept whole.
	fn table(words: &[u32]) -> Table<'_> {
		Table {
			circuit: shared(),
			words,
			program: &[],
			public: &[],
		}
	}

	/// Some compressions of no pattern.
	fn calls(seed: u8, count: usize) -> Vec<Call> {
		let mut rng = Rng::from_seed(&[seed; 32]);
		let mut word = || u32::from_le_bytes(rng.bytes());
		let call = |_| Call {
			cv: std::array::from_fn(|_| word()),
			block: std::array::from_fn(|_| word()),
			len: word() % 65,
			flags: word() % 128,
		};
		(0..count).map(call).collect()
	}

	/// The compressions `calls`, gathered.
	fn gathered(calls: &[Call]) -> Compressions {
		let mut all = Compressions::new();
		for call in calls {
			all.push(*call);
		}
		all
	}

	/// A table that asks: a row holds a compression and what it is said
	/// to give, and sends the list that says so. Nothing else is said of
	/// its words.
	fn asker() -> Circuit {
		let mut symbolic = Symbolic::new();
		let first = symbolic.free();
		for _ in 1..3 + 8 + 16 + 8 {
			symbolic.free();
		}
		let at = symbolic.place(&first);
		let four = |from: usize| Sum::of(Source::Row, at + from, 4);
		let head = Sum::of(Source::Row, at, 3);
		let (cv, block) = ([3, 7].map(four), [11, 15, 19, 23].map(four));
		symbolic.send(ask::compression(head, cv, block, [27, 31].map(four)));
		symbolic.finish(0, 0)
	}

	/// The rows of a table that asks for `calls`, each said to give
	/// what `given` makes of it.
	fn asking(circuit: &Circuit, calls: &[Call], given: impl Fn(&Call) -> [u32; 8]) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let mut words = vec![0u32; cols * calls.len().next_power_of_two()];
		for (call, row) in calls.iter().zip(words.chunks_exact_mut(cols)) {
			let head = [COMPRESSION, call.len, call.flags];
			let all = head.iter().chain(&call.cv).chain(&call.block);
			let all: Vec<u32> = all.copied().chain(given(call)).collect();
			row[..all.len()].copy_from_slice(&all);
		}
		words
	}

	#[test]
	fn compression_circuit() {
		// A row and its constraints are each within 512: there is room
		// for a compression and for saying it, and for little more.
		let circuit = shared();
		assert_eq!((circuit.log_cols, circuit.program_cols), (9, 0));
		assert_eq!(circuit.constraints.len(), 448 + 3 + 26 + 8);
		assert!(circuit.muls.is_empty() && circuit.sends.is_empty());
		assert_eq!(circuit.receives.len(), 1);
		assert_eq!(circuit.receives[0].len(), 9);
		assert!(circuit.public_sends.is_empty());
	}

	#[test]
	fn compression_rows() {
		// Each compression is a row that holds, and receives the list
		// that says it: and the rows that are not in use receive
		// nothing.
		for count in [0, 1, 3, 4] {
			let asked = calls(count as u8, count);
			let mut all = Compressions::new();
			for call in &asked {
				assert_eq!(all.push(*call), call.given());
			}
			assert_eq!((all.len(), all.is_empty()), (count, count == 0));
			let words = all.rows(shared());
			assert_eq!(words.len(), 512 * count.next_power_of_two());
			let table = table(&words);
			assert_eq!(table.broken(), None);
			let (sent, received) = table.traffic();
			assert!(sent.is_empty());
			let said: Vec<_> = asked.iter().map(Call::said).collect();
			assert_eq!(received, said);
		}
		// What a compression gives is BLAKE3's.
		let call = calls(9, 1)[0];
		let out = crate::blake3::compress(&call.cv, &call.block, 0, call.len, call.flags);
		assert_eq!(call.given(), out[..8]);
		assert_eq!(call.said().len(), 9);
	}

	#[test]
	fn compression_at_least() {
		let mut all = Compressions::new();
		all.push(calls(1, 1)[0]);
		assert_eq!(all.log_rows(), 0);
		all.at_least(2);
		assert_eq!(all.log_rows(), 2);
		let words = all.rows(shared());
		assert_eq!(words.len(), 4 * 512);
		assert_eq!(table(&words).broken(), None);
		assert_eq!(table(&words).traffic().1.len(), 1);
	}

	#[test]
	fn compression_bound() {
		// No word that a row's list names can be other than it is: a
		// row cannot say a compression that is not one.
		let asked = calls(5, 3);
		let all = gathered(&asked);
		let words = all.rows(shared());
		let given = shared().receives[0][7].elements[0].word;
		// The kind, the length, the flags, the chaining value, the
		// block, whether it is in use: and what is given.
		for at in (0..29).chain(given..given + 8) {
			for bit in [1, 1 << 31] {
				let mut altered = words.clone();
				altered[512 + at] ^= bit;
				assert!(table(&altered).broken().is_some(), "word {}", at);
			}
		}
		// A row that is not in use has nothing in it: not a kind, not
		// anything to hash, and nothing given.
		for at in (0..29).chain(given..given + 8) {
			let mut altered = words.clone();
			assert_eq!(altered[3 * 512 + at], 0);
			altered[3 * 512 + at] ^= 1;
			assert!(table(&altered).broken().is_some(), "word {}", at);
		}
		// Nor is a row in use by its kind alone, or by all but its kind.
		let mut altered = words.clone();
		altered[3 * 512] = COMPRESSION;
		assert!(table(&altered).broken().is_some());
		let mut altered = words.clone();
		altered[512] = 0;
		assert!(table(&altered).broken().is_some());
	}

	#[test]
	fn compression_asked() {
		// A table that asks, and the table that does what is asked:
		// what the one sends is what the other receives.
		let asked = calls(7, 3);
		let all = gathered(&asked);
		let (asker, done) = (asker(), all.rows(shared()));
		let with = |words: &[u32]| {
			let asking = Table {
				circuit: &asker,
				words,
				program: &[],
				public: &[],
			};
			balanced(&[asking, table(&done)])
		};
		assert!(with(&asking(&asker, &asked, Call::given)));
		// In any order.
		let other = [asked[2], asked[0], asked[1]];
		assert!(with(&asking(&asker, &other, Call::given)));
		// One that is said to give what it does not: nothing does that.
		let wrong = |call: &Call| {
			let mut given = call.given();
			given[3] ^= 1;
			given
		};
		assert!(!with(&asking(&asker, &asked, wrong)));
		// One that was not done; and one that was done and not asked
		// for; and one asked for twice that was done once.
		assert!(!with(&asking(&asker, &calls(8, 3), Call::given)));
		assert!(!with(&asking(&asker, &asked[..2], Call::given)));
		let twice = [asked[0], asked[0], asked[1], asked[2]];
		assert!(!with(&asking(&asker, &twice, Call::given)));
		// Nothing asked of nothing done.
		let none = Compressions::new().rows(shared());
		assert!(balanced(&[table(&none)]));
	}

	#[test]
	fn compression_proven() {
		// The two, proven together.
		let asked = calls(11, 2);
		let all = gathered(&asked);
		let (asker, done) = (asker(), all.rows(shared()));
		let template = Params {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 4,
			query_bits: 0,
			round_bits: 0,
		};
		let proven = |given: &dyn Fn(&Call) -> [u32; 8]| {
			let words = asking(&asker, &asked, given);
			let asking = Table {
				circuit: &asker,
				words: &words,
				program: &[],
				public: &[],
			};
			let tables = [asking, table(&done)];
			let mut transcript = Transcript::new(b"asked");
			let proof = prove(&template, &tables, None, &mut transcript);
			let stated = [Stated::of(&tables[0]), Stated::of(&tables[1])];
			let mut transcript = Transcript::new(b"asked");
			verify(&template, &stated, None, &proof, &mut transcript)
		};
		assert!(proven(&Call::given));
		assert!(!proven(&|call| call.given().map(|word| word ^ 2)));
	}

	#[test]
	fn compression_hashed() {
		// A hash, a compression at a time, is the hash: and each
		// compression begins from what the one before gave.
		let bytes: Vec<u8> = (0..1024u32).map(|at| (at * 11 + 5) as u8).collect();
		for len in [0, 1, 63, 64, 65, 128, 500, 1024] {
			let (calls, digest) = hashed(Domain::Leaf, &bytes[..len]);
			assert_eq!(
				digest,
				hash_in(Domain::Leaf, &[&bytes[..len]]),
				"{} bytes",
				len
			);
			assert_eq!(calls.len(), len.div_ceil(64).max(1));
			assert_eq!(calls[0].cv, [Domain::Leaf as u32, 0, 0, 0, 0, 0, 0, 0]);
			for two in calls.windows(2) {
				assert_eq!(two[1].cv, two[0].given());
			}
			let lens: u32 = calls.iter().map(|call| call.len).sum();
			assert_eq!(lens as usize, len);
			// Gathered, they are that many rows more.
			let mut all = Compressions::new();
			assert_eq!(all.hash(Domain::Leaf, &bytes[..len]), digest);
			assert_eq!(all.len(), calls.len());
		}
	}

	#[test]
	fn compression_numbered() {
		// A numbered hash, a compression at a time, is the numbered
		// hash.
		let data = [5u8; 64];
		let mut all = Compressions::new();
		let made = all.hash_numbered(Domain::Tree, [7, 8, 9], &data);
		assert_eq!(
			made,
			crate::hash::hash_numbered(Domain::Tree, [7, 8, 9], &[&data])
		);
		assert_eq!(all.len(), 1);
		assert_eq!(
			all.given(0),
			Call {
				cv: [Domain::Tree as u32, 7, 8, 9, 0, 0, 0, 0],
				block: [0x0505_0505; 16],
				len: 64,
				flags: 27
			}
			.given()
		);
	}

	#[test]
	#[should_panic(expected = "more than is hashed as one chunk")]
	fn compression_hashed_long() {
		hashed(Domain::Leaf, &[0; 1025]);
	}

	#[test]
	fn compression_asker_circuit() {
		// The table that asks, in these tests, is as narrow as what it
		// says.
		let asker = asker();
		assert_eq!((asker.log_cols, asker.constraints.len()), (6, 0));
		assert_eq!(asker.sends[0].len(), 9);
	}
}
