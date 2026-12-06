//! Signatures, as a table: a row for each, which takes a signature
//! from the message that it is of to the entry that says a key signed
//! it, and puts the entry into the set of all that the proof knows to
//! be signed ([`crate::signature`]). The row does none of the work
//! itself. It asks for it ([`crate::ask`]), and what makes the row a
//! check of a signature is that the same words are in what it asks
//! for, one thing after another:
//!
//! 1. the hash of the key's seed, the leaf, the signature's own value
//!    and the message: what the one-time key signed, two compressions;
//! 2. the chains of that, for the seed and the leaf, to a one-time key
//!    ([`crate::chains`]);
//! 3. the way up from that one-time key, at the leaf's place, to the
//!    root of a key ([`crate::climb`]);
//! 4. the hash of that root, the seed and the tree's height: a key's
//!    hash, as an output names it;
//! 5. the hash of that, the message and the leaf: the entry, two
//!    compressions;
//! 6. the entry put into the set, where no entry was: the set's root
//!    before and after, by a change of one leaf of its tree.
//!
//! Nothing is said of whose key it is. Whatever a signature holds, it
//! is a signature by *some* key of *some* hash, and the entry is that
//! hash's: so a signature that is not the key's it claims to be puts
//! an entry in the set that nothing will look for.
//!
//! # The set
//!
//! A tree of a fixed height ([`crate::tree`]), all empty before the
//! first signature of a run. Each row has the root as the row before
//! left it and leaves it with its entry in. Where an entry goes is the
//! prover's to say, as it must be where none is, and what looks an
//! entry up asks only that it is somewhere. The last row of a run is
//! asked for the set, by its root: and it is the table itself that
//! asks, once, for the root that is its public values. So a proof of
//! the table states the set.

use crate::ask::{self, CHAINS, CHANGE, CLIMB, COMPRESSION, SIGNED};
use crate::blake3::{CHUNK_END, CHUNK_START, KEYED_HASH, ROOT};
use crate::chains::Chains;
use crate::circuit::{Circuit, Concrete, Ctx, Source, Sum, Symbolic};
use crate::climb::Ways;
use crate::compression::Compressions;
use crate::field::F;
use crate::hash::{Digest, Domain};
use crate::signature::{Signature, digest, entry, key_hash};
use crate::tree::{EMPTY, Tree};

/// Where the words of a row are that the row after reads: the first of
/// the row.
mod at {
	/// Whether the row is in use, is the first of a run, is the last:
	/// each all ones or nothing.
	pub const ON: usize = 0;
	/// The root of the set after the row's entry is in it.
	pub const AFTER: usize = 11;
	/// How many words the prover gives.
	pub const FREE: usize = 98;
}

/// The words of `digest`, four bytes to a word.
fn words(digest: &[u8]) -> Vec<u32> {
	let word = |four: &[u8]| u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
	digest.chunks_exact(4).map(word).collect()
}

/// What a row computes, as it is run: the words that its lists name,
/// each by the first of its words.
struct Row<V> {
	/// The roots of the set before and after.
	before: Vec<V>,
	after: Vec<V>,
	seed: Vec<V>,
	randomizer: Vec<V>,
	message: Vec<V>,
	/// What the first block of what was signed is given as, and the
	/// whole of it.
	half_signed: Vec<V>,
	signed: Vec<V>,
	one_time: Vec<V>,
	root: Vec<V>,
	key: Vec<V>,
	/// What the first block of the entry is given as, and the entry.
	half_entry: Vec<V>,
	entry: Vec<V>,
	place: V,
	leaf: V,
	height: V,
	/// What is asked of the compression table, four ways: a first
	/// block of two, the second of what was signed, the key's hash,
	/// and the second of the entry. Each is the kind, the length and
	/// the flags.
	asked: [[V; 3]; 4],
	/// The numbers of the three domains.
	domains: [V; 3],
	/// The kinds of the chains, the climb and the change, each as the
	/// first word of its list's head: and the kind of the set, with the
	/// root as the last row says it.
	chains: V,
	climb: V,
	change: V,
	said: V,
	said_root: Vec<V>,
}

/// A row, written once: for a set of `2^height` places.
fn row<C: Ctx>(c: &mut C, height: usize) -> Row<C::V> {
	let free = |c: &mut C, count: usize| -> Vec<C::V> { (0..count).map(|_| c.free()).collect() };
	let masks = free(c, 3);
	let (on, first, last) = (&masks[0], &masks[1], &masks[2]);
	let (before, after) = (free(c, 8), free(c, 8));
	let seed = free(c, 4);
	let (randomizer, message) = (free(c, 8), free(c, 8));
	let (half_signed, signed) = (free(c, 8), free(c, 8));
	let (one_time, root, key) = (free(c, 8), free(c, 8), free(c, 8));
	let (half_entry, entry) = (free(c, 8), free(c, 8));
	let place = c.free();
	let ones = c.constant(!0);

	// Each mask is one bit in every place. A row that is not in use is
	// neither first nor last.
	for mask in &masks {
		let turned = c.rotr(mask, 1);
		let uneven = c.xor(mask, &turned);
		c.zero(&uneven);
	}
	let off = c.xor(on, &ones);
	c.disjoint(first, &off);
	c.disjoint(last, &off);
	// A row that is in use and is not the first goes on from the row
	// before, which must be in use: the set is as that row left it.
	// The first begins from the set with nothing in it.
	let goes = c.xor(on, first);
	let before_on = c.of(Source::Before, at::ON);
	let before_off = c.xor(&before_on, &ones);
	c.disjoint(&goes, &before_off);
	let empty = words(&Tree::new(height, Domain::Signed).root());
	for (word, own) in before.iter().enumerate() {
		let left = c.of(Source::Before, at::AFTER + word);
		let differs = c.xor(own, &left);
		c.disjoint(&differs, &goes);
		let nothing = c.constant(empty[word]);
		let differs = c.xor(own, &nothing);
		c.disjoint(&differs, first);
	}

	// What is asked for, each said only by a row that is in use. The
	// rest of each list is the words above: which a row that is not in
	// use has as nothing, or it would ask for what nothing does.
	let gated = |c: &mut C, word: u32| {
		let word = c.constant(word);
		c.and(on, &word)
	};
	let both = KEYED_HASH | CHUNK_START | CHUNK_END | ROOT;
	let heads = [
		(64, KEYED_HASH | CHUNK_START),
		(32, KEYED_HASH | CHUNK_END | ROOT),
		(52, both),
		(4, KEYED_HASH | CHUNK_END | ROOT),
	];
	let asked = heads.map(|(len, flags)| [gated(c, COMPRESSION), gated(c, len), gated(c, flags)]);
	let domains =
		[Domain::Signing, Domain::KeyHash, Domain::Entry].map(|domain| gated(c, domain as u32));
	// The leaf is beside the kind of the chains, and the height is
	// between the kind of the climb and its domain: each is of the
	// list's head, three words or two as one.
	let chains = gated(c, CHAINS);
	let leaf = c.free();
	let climb = gated(c, CLIMB);
	let tall = c.free();
	gated(c, Domain::Key as u32);
	let change = gated(c, CHANGE);
	gated(c, height as u32);
	gated(c, Domain::Signed as u32);
	// And what the last row says: the set, by its root.
	let kind = c.constant(SIGNED);
	let said = c.and(last, &kind);
	let said_root = after.iter().map(|word| c.and(last, word)).collect();
	Row {
		before,
		after,
		seed,
		randomizer,
		message,
		half_signed,
		signed,
		one_time,
		root,
		key,
		half_entry,
		entry,
		place,
		leaf,
		height: tall,
		asked,
		domains,
		chains,
		climb,
		change,
		said,
		said_root,
	}
}

/// The table's circuit, for a set of `2^height` places.
pub fn circuit(height: usize) -> Circuit {
	circuit_of(height, true)
}

/// The same: which states the set as its public values, if `stated`
/// is set, and otherwise is asked for it by another table of its
/// proof.
pub fn circuit_of(height: usize, stated: bool) -> Circuit {
	let mut symbolic = Symbolic::new();
	let made = row(&mut symbolic, height);
	let at = |symbolic: &Symbolic, word: &_| symbolic.place(word);
	let run = |symbolic: &Symbolic, word: &_, words: usize| {
		Sum::of(Source::Row, at(symbolic, word), words)
	};
	let halves = |symbolic: &Symbolic, words: &[_]| {
		let first = at(symbolic, &words[0]);
		[
			Sum::of(Source::Row, first, 4),
			Sum::of(Source::Row, first + 4, 4),
		]
	};
	let nothing = Sum::default;
	let s = &symbolic;
	let head = |way: usize| run(s, &made.asked[way][0], 3);
	let domain = |which: usize| [run(s, &made.domains[which], 1), nothing()];
	let (leaf, tall) = (run(s, &made.leaf, 1), run(s, &made.height, 1));
	let seed = run(s, &made.seed[0], 4);
	let [message_low, message_high] = halves(s, &made.message);
	let [randomizer_low, randomizer_high] = halves(s, &made.randomizer);
	let [root_low, root_high] = halves(s, &made.root);
	let [key_low, key_high] = halves(s, &made.key);
	let lists = vec![
		// What the one-time key signed: two blocks.
		ask::compression(
			head(0),
			domain(0),
			[seed.clone(), leaf.clone(), randomizer_low, randomizer_high],
			halves(s, &made.half_signed),
		),
		ask::compression(
			head(1),
			halves(s, &made.half_signed),
			[
				message_low.clone(),
				message_high.clone(),
				nothing(),
				nothing(),
			],
			halves(s, &made.signed),
		),
		// Its chains, to a one-time key.
		ask::chains(
			run(s, &made.chains, 2),
			seed.clone(),
			halves(s, &made.signed),
			halves(s, &made.one_time),
		),
		// The way up from that to the root of a key.
		ask::climb(
			run(s, &made.climb, 3),
			halves(s, &made.one_time),
			leaf.clone(),
			[root_low.clone(), root_high.clone()],
		),
		// The key's hash.
		ask::compression(
			head(2),
			domain(1),
			[root_low, root_high, seed, tall],
			[key_low.clone(), key_high.clone()],
		),
		// The entry: two blocks.
		ask::compression(
			head(0),
			domain(2),
			[key_low, key_high, message_low, message_high],
			halves(s, &made.half_entry),
		),
		ask::compression(
			head(3),
			halves(s, &made.half_entry),
			[leaf, nothing(), nothing(), nothing()],
			halves(s, &made.entry),
		),
		// And the entry put into the set, where there was none.
		ask::change(
			run(s, &made.change, 3),
			[[nothing(), nothing()], halves(s, &made.entry)],
			run(s, &made.place, 1),
			[halves(s, &made.before), halves(s, &made.after)],
		),
	];
	let said = ask::signed(run(s, &made.said, 1), halves(s, &made.said_root));
	for list in lists {
		symbolic.send(list);
	}
	symbolic.receive(said);
	// The set is what the table states: it asks its own last row for
	// it, by the root that is its public values.
	if !stated {
		return symbolic.finish(0, 0);
	}
	let root = [0, 4].map(|word| Sum::of(Source::Public, word, 4));
	symbolic.send_public(ask::signed(Sum::constant(F(SIGNED.into())), root));
	symbolic.finish(0, 8)
}

/// The public values of the table, when the set that it states has
/// the root `root`: the root's words.
pub fn stated(root: &Digest) -> Vec<u32> {
	words(root)
}

/// The signatures of a proof, as they are gathered: with all the work
/// that they ask for, each kind in the table that does it.
pub struct Signatures {
	/// The set, as it is with the signatures so far.
	set: Tree,
	/// For each signature, the words of its row that the prover gives.
	rows: Vec<Vec<u32>>,
	pub chains: Chains,
	pub climbs: Ways,
	pub changes: Ways,
	pub asked: Compressions,
	/// The fewest rows that the table is to have, as a power of two.
	least: usize,
}

impl Signatures {
	/// No signatures yet, for a set of `2^height` places.
	pub fn new(height: usize) -> Self {
		assert!(height >= 1, "a set of one place");
		Self {
			set: Tree::new(height, Domain::Signed),
			rows: Vec::new(),
			chains: Chains::new(),
			climbs: Ways::climbs(),
			changes: Ways::changes(),
			asked: Compressions::new(),
			least: 0,
		}
	}

	/// How many signatures there are.
	pub fn len(&self) -> usize {
		self.rows.len()
	}

	/// Whether there are none.
	pub fn is_empty(&self) -> bool {
		self.rows.is_empty()
	}

	/// The root of the set as it is.
	pub fn root(&self) -> Digest {
		self.set.root()
	}

	/// The set as it is: the entry of each signature, at the place of
	/// its number.
	pub fn set(&self) -> &Tree {
		&self.set
	}

	/// The circuit of the signatures' own table.
	pub fn circuit(&self) -> Circuit {
		circuit(self.set.height())
	}

	/// One more: `signature`, as a signature of `message` by a key of
	/// the seed `seed` and of `height` levels. It is not asked whether
	/// it is one: what is given is the entry that it makes, which is
	/// the entry of whatever key the signature is of.
	pub fn push(
		&mut self,
		seed: &[u8; 16],
		height: usize,
		message: &Digest,
		signature: &Signature,
	) -> Digest {
		let place = self.rows.len() as u128;
		assert!(
			place >> self.set.height() == 0,
			"more signatures than the set has places"
		);
		assert!(
			signature.beside.len() == height,
			"a way of another length than the key's"
		);
		let (leaf, randomizer) = (signature.leaf, &signature.randomizer);
		// What was signed, a block at a time: the first block's hash is
		// what the second begins from.
		let mut first = seed.to_vec();
		first.extend(leaf.to_le_bytes());
		first.extend([0; 12]);
		first.extend(randomizer);
		let before = self.asked.len();
		let signed = self
			.asked
			.hash(Domain::Signing, &[&first[..], message].concat());
		let half_signed = self.asked.given(before);
		debug_assert!(signed == digest(seed, leaf, randomizer, message));
		// The chains, and the way up.
		let one_time = self
			.chains
			.push(seed, leaf, &signed, &signature.chains, &mut self.asked);
		let ways = (&mut self.climbs, u128::from(leaf), &signature.beside);
		let root = ways
			.0
			.push(Domain::Key, ways.1, &[one_time], ways.2, &mut self.asked)[0];
		// The key's hash, and the entry.
		let tall = (height as u32).to_le_bytes();
		let key = self
			.asked
			.hash(Domain::KeyHash, &[&root[..], seed, &tall].concat());
		debug_assert!(key == key_hash(&root, seed, height));
		let before = self.asked.len();
		let made = self.asked.hash(
			Domain::Entry,
			&[&key[..], message, &leaf.to_le_bytes()].concat(),
		);
		let half_entry = self.asked.given(before);
		debug_assert!(made == entry(&key, message, leaf));
		// Into the set.
		let (old, beside) = (self.set.root(), self.set.beside(place));
		self.set.put(place, made);
		self.changes.push(
			Domain::Signed,
			place,
			&[EMPTY, made],
			&beside,
			&mut self.asked,
		);
		// The row: its words in the order that it asks for them.
		let mask = |set: bool| if set { !0 } else { 0 };
		let mut free = vec![!0, mask(self.rows.is_empty()), 0];
		free.extend(words(&old));
		free.extend(words(&self.set.root()));
		free.extend(words(seed));
		free.extend(words(randomizer));
		free.extend(words(message));
		free.extend(half_signed);
		for whole in [&signed, &one_time, &root, &key] {
			free.extend(words(whole));
		}
		free.extend(half_entry);
		free.extend(words(&made));
		free.extend([place as u32, leaf, height as u32]);
		// It is the last, until another comes.
		if let Some(last) = self.rows.last_mut() {
			last[2] = 0;
		}
		free[2] = !0;
		self.rows.push(free);
		made
	}

	/// Has the signatures' own table be of `2^log_rows` rows at the
	/// least.
	pub fn at_least(&mut self, log_rows: usize) {
		self.least = log_rows;
	}

	/// How many rows the signatures' own table has, as a power of two.
	pub fn log_rows(&self) -> usize {
		let needed = self.rows.len().next_power_of_two().trailing_zeros() as usize;
		needed.max(self.least)
	}

	/// The rows of the signatures' own table.
	pub fn rows(&self, circuit: &Circuit) -> Vec<u32> {
		let cols = 1usize << circuit.log_cols;
		let count = 1usize << self.log_rows();
		let mut words = vec![0u32; cols * count];
		let idle = vec![0u32; at::FREE];
		// The row before the first is the last.
		let mut before = vec![0u32; cols];
		for pass in 0..2 {
			for at in 0..count {
				let free = self.rows.get(at).unwrap_or(&idle);
				let mut concrete = Concrete::new(free, &before, &[], &[]);
				row(&mut concrete, self.set.height());
				let made = concrete.words;
				before[..made.len()].copy_from_slice(&made);
				if pass == 1 {
					words[cols * at..][..made.len()].copy_from_slice(&made);
				}
			}
		}
		words
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Stated, prove, verify};
	use crate::chains;
	use crate::circuit::{Circuit, Table, balanced};
	use crate::climb;
	use crate::commit::Params;
	use crate::compression;
	use crate::hash::{Digest, Domain};
	use crate::signature::{Secret, entry};
	use crate::signed::{Signatures, at, circuit, stated};
	use crate::transcript::Transcript;
	use crate::tree::Tree;
	use std::sync::OnceLock;

	/// The circuits of the work that a signature asks for, made once
	/// for all the tests: the chains, climbs, changes and compressions.
	fn shared() -> &'static [Circuit; 4] {
		static CIRCUITS: OnceLock<[Circuit; 4]> = OnceLock::new();
		CIRCUITS.get_or_init(|| {
			[
				chains::circuit(),
				climb::climbs(),
				climb::changes(),
				compression::circuit(),
			]
		})
	}

	/// A key for the tests, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[5; 32], 2))
	}

	/// How many words a row has: the 98 that the prover gives, and 30
	/// that say a thing or nothing.
	const WORDS: usize = at::FREE + 30;

	/// A table, with no program: and with nothing for its public
	/// values, if it has any, which is enough to see whether its rows
	/// hold.
	fn table<'a>(circuit: &'a Circuit, words: &'a [u32]) -> Table<'a> {
		Table {
			circuit,
			words,
			program: &[],
			public: &[0; 8][..circuit.public_words],
		}
	}

	/// All that some signatures are proven with but their own rows:
	/// the rows of the work that they ask for, made once.
	struct Rest {
		own: Circuit,
		done: [Vec<u32>; 4],
	}

	impl Rest {
		fn new(signatures: &Signatures) -> Self {
			let [chains, climbs, changes, compressions] = shared();
			Self {
				own: signatures.circuit(),
				done: [
					signatures.chains.rows(chains),
					signatures.climbs.rows(climbs),
					signatures.changes.rows(changes),
					signatures.asked.rows(compressions),
				],
			}
		}

		/// The signatures' own table, of the rows `rows`, when it
		/// states the set of the root `root`.
		fn own<'a>(&'a self, rows: &'a [u32], root: &'a [u32]) -> Table<'a> {
			Table {
				circuit: &self.own,
				words: rows,
				program: &[],
				public: root,
			}
		}

		/// Whether what the signatures' rows `rows` send and receive
		/// is what the rest receive and send, when the table states
		/// the set of the root `root`.
		fn balanced(&self, rows: &[u32], root: &Digest) -> bool {
			let root = stated(root);
			let mut tables = vec![self.own(rows, &root)];
			let done = shared().iter().zip(&self.done);
			tables.extend(done.map(|(circuit, rows)| table(circuit, rows)));
			balanced(&tables)
		}

		/// Whether every table holds besides.
		fn holds(&self, rows: &[u32], root: &Digest) -> bool {
			let done = shared().iter().zip(&self.done);
			let all = done
				.map(|(circuit, rows)| table(circuit, rows))
				.chain([table(&self.own, rows)]);
			all.into_iter().all(|table| table.broken().is_none()) && self.balanced(rows, root)
		}
	}

	#[test]
	fn signed_circuit() {
		// A row is within 128 words, with no program: it asks for
		// eight things, and is asked for one.
		let circuit = circuit(3);
		assert_eq!((circuit.log_cols, circuit.program_cols), (7, 0));
		assert!(circuit.muls.is_empty());
		assert_eq!((circuit.public_words, circuit.public_sends.len()), (8, 1));
		assert_eq!((circuit.sends.len(), circuit.receives.len()), (8, 1));
		assert_eq!(circuit.receives[0].len(), 3);
		assert_eq!(circuit.constraints.len(), 3 + 3 + 16 + 30);
		// A set of another height is another circuit: it begins from
		// another root.
		assert_ne!(circuit.constraints, super::circuit(4).constraints);
	}

	#[test]
	fn signed_signatures() {
		// Three signatures by one key: every table of them holds, and
		// what the last row says is the set of their three entries.
		let (secret, public) = (key(), key().public());
		let mut signatures = Signatures::new(2);
		let mut set = Tree::new(2, Domain::Signed);
		for leaf in 0..3u32 {
			let message = [leaf as u8 + 1; 32];
			let signature = secret.sign(leaf, &message);
			let made = signatures.push(&public.seed, public.height, &message, &signature);
			// The entry is the key's, of that message and that leaf.
			assert_eq!(made, entry(&public.hash(), &message, leaf));
			set.put(u128::from(leaf), made);
			assert_eq!(signatures.root(), set.root());
		}
		assert_eq!((signatures.len(), signatures.is_empty()), (3, false));
		let rest = Rest::new(&signatures);
		let rows = signatures.rows(&rest.own);
		assert!(rest.holds(&rows, &set.root()));
		// It is the set of those three, and of nothing else: not the
		// set before the last, nor an empty one.
		assert!(!rest.balanced(&rows, &[7; 32]));
		assert!(!rest.balanced(&rows, &Tree::new(2, Domain::Signed).root()));
	}

	#[test]
	fn signed_forged() {
		// A signature that is not the key's: the rows hold, and the
		// entry that it makes is not the key's.
		let (secret, public) = (key(), key().public());
		let message = [9; 32];
		let mut forged = secret.sign(1, &message);
		forged.chains[20][3] ^= 1;
		assert!(!forged.verify(&public, &message));
		let mut signatures = Signatures::new(1);
		let made = signatures.push(&public.seed, public.height, &message, &forged);
		assert_ne!(made, entry(&public.hash(), &message, 1));
		let rest = Rest::new(&signatures);
		assert!(rest.holds(&signatures.rows(&rest.own), &signatures.root()));
		// Nor is one that is said to be of another message.
		let mut signatures = Signatures::new(1);
		let made = signatures.push(
			&public.seed,
			public.height,
			&[8; 32],
			&secret.sign(1, &message),
		);
		assert_ne!(made, entry(&public.hash(), &[8; 32], 1));
	}

	#[test]
	fn signed_bound() {
		// No word that the prover gives can be other than it is: what a
		// row holds is what it asks for, and what it is asked for.
		let (secret, public) = (key(), key().public());
		let message = [4; 32];
		let mut signatures = Signatures::new(1);
		signatures.push(
			&public.seed,
			public.height,
			&message,
			&secret.sign(2, &message),
		);
		let rest = Rest::new(&signatures);
		let rows = signatures.rows(&rest.own);
		let root = signatures.root();
		assert!(rest.holds(&rows, &root));
		let own = table(&rest.own, &rows);
		// Every word of the row is one that the prover gives or one
		// that is made from those: there is none that nothing says
		// anything of.
		assert_eq!(1 << own.circuit.log_cols, WORDS);
		for word in 0..WORDS {
			let mut altered = rows.clone();
			altered[word] ^= 1;
			let own_altered = table(&rest.own, &altered);
			let broken = own_altered.broken_at(0).is_some();
			let still = !broken && rest.balanced(&altered, &root);
			assert!(!still, "word {}", word);
		}
	}

	#[test]
	fn signed_runs() {
		// A row that does not begin a run goes on from the one before:
		// its set is that row's. And a row that is not in use is none
		// of a run.
		let (secret, public) = (key(), key().public());
		let mut signatures = Signatures::new(2);
		for leaf in 0..2u32 {
			let message = [leaf as u8 + 1; 32];
			signatures.push(
				&public.seed,
				public.height,
				&message,
				&secret.sign(leaf, &message),
			);
		}
		let own = signatures.circuit();
		let broken = |spoil: &dyn Fn(&mut Signatures)| {
			let mut other = Signatures::new(2);
			other.rows = signatures.rows.clone();
			spoil(&mut other);
			let rows = other.rows(&own);
			table(&own, &rows).broken().is_some()
		};
		assert!(!broken(&|_| {}));
		// The second begins from another set than the first left.
		assert!(broken(&|signatures| signatures.rows[1][3] ^= 1));
		// The first begins from a set that is not empty.
		assert!(broken(&|signatures| signatures.rows[0][3] ^= 1));
		// A row that is first or last and not in use.
		assert!(broken(&|signatures| signatures.rows.push({
			let mut idle = vec![0; at::FREE];
			idle[1] = !0;
			idle
		})));
		// A row that goes on from one that is not in use.
		assert!(broken(&|signatures| {
			signatures.rows.insert(1, vec![0; at::FREE]);
		}));
		signatures.at_least(3);
		assert_eq!(signatures.log_rows(), 3);
		assert_eq!(signatures.rows(&own).len(), 8 * 128);
	}

	#[test]
	#[ignore = "slow: two signatures, and all the work that they ask for, proven"]
	fn signed_proven() {
		let (secret, public) = (key(), key().public());
		let mut signatures = Signatures::new(1);
		for leaf in 0..2u32 {
			let message = [leaf as u8 + 7; 32];
			signatures.push(
				&public.seed,
				public.height,
				&message,
				&secret.sign(leaf, &message),
			);
		}
		let rest = Rest::new(&signatures);
		let rows = signatures.rows(&rest.own);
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
		let proven = |root: &Digest| {
			let root = stated(root);
			let done = shared().iter().zip(&rest.done);
			let mut tables: Vec<Table> = done.map(|(circuit, rows)| table(circuit, rows)).collect();
			tables.push(rest.own(&rows, &root));
			let mut transcript = Transcript::new(b"signed");
			let proof = prove(&template, &tables, None, &mut transcript);
			let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
			let mut transcript = Transcript::new(b"signed");
			verify(&template, &stated, None, &proof, &mut transcript)
		};
		assert!(proven(&signatures.root()));
		assert!(!proven(&[1; 32]));
	}

	#[test]
	#[should_panic(expected = "more signatures than the set has places")]
	fn signed_full() {
		let (secret, public) = (key(), key().public());
		let mut signatures = Signatures::new(1);
		let signature = secret.sign(0, &[1; 32]);
		for _ in 0..3 {
			signatures.push(&public.seed, public.height, &[1; 32], &signature);
		}
	}

	#[test]
	#[should_panic(expected = "a set of one place")]
	fn signed_no_height() {
		Signatures::new(0);
	}

	#[test]
	#[should_panic(expected = "a way of another length than the key's")]
	fn signed_other_height() {
		let (secret, public) = (key(), key().public());
		let signature = secret.sign(0, &[1; 32]);
		Signatures::new(1).push(&public.seed, 3, &[1; 32], &signature);
	}
}
