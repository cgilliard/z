//! Nodes: proofs that check proofs. A proof of many leaves is made by
//! checking each leaf in a node (a **wrap**), and then two nodes in
//! one (a **join**), again and again, until one node is left.
//!
//! # One shape
//!
//! A node is a proof of a machine and a hash table
//! ([`crate::recursion`]) of fixed numbers of rows, with fixed
//! parameters ([`Nodes`]). The rows are enough to check two such
//! proofs: so a join's children are nodes, a join is a node, and one
//! join does for every level of any tree. (A join may also be made
//! for children of another size than its own, [`Nodes::join_of`]: it
//! is then another program.)
//!
//! # What a node states
//!
//! Three hashes ([`Said`]), hashed into the machine's two public
//! elements:
//!
//! - the **set**: the root of the tree of programs that the node, and
//!   every node under it, was held to;
//! - where the run of leaves under it **begins**;
//! - where it **ends**.
//!
//! What a beginning and an end are is the leaf's to say. A node only
//! carries them, and a join holds one's end to be the next's
//! beginning.
//!
//! # Names, and the set
//!
//! A program's name is the root of its commitment: for a node, of the
//! machine's program and the hash table's together. A node's tables
//! go by what it checks and by nothing that a proof holds, so a wrap
//! of one kind of leaf has one name, and the join has one.
//!
//! The set is a Merkle tree of the names that a join takes ([`Set`]).
//! A join does not have the set in its program: it is given the root
//! by whoever makes its rows, finds each child's name to be under it,
//! finds each child to have stated the same root, and states it. So
//! the join's own name can be in the set that it checks against; and
//! whoever takes the node at the top holds the root that it states to
//! be the one that they know.
//!
//! # The wrap
//!
//! A wrap checks one proof, of a leaf, which may be of any tables. The
//! leaf's shape and the root of its programs are in the wrap's own
//! program, so the wrap's name says which kind of leaf it took. The
//! leaf's public values are sixteen words, of its first table: where
//! it begins and where it ends. The wrap states them, with a set that
//! it is given and does nothing with: it is for the join over it to
//! find that the wrap is in that set.
//!
//! # The join
//!
//! A join is given, of each of two nodes, its name and the three
//! hashes that it states. It finds each proof to verify against its
//! name and to state the hash of the three; each name to be in the
//! set; both sets to be the one; and the first's end to be the
//! second's beginning. It states the set, the first's beginning and
//! the second's end.

use crate::alg::Alg;
use crate::argument::{self, Proof, Stated, Timed, commit_programs};
use crate::circuit::Circuit;
use crate::commit::Params;
use crate::field::F;
use crate::hash::Digest;
use crate::hashes;
use crate::machine;
use crate::merkle::Tree;
use crate::recursion::{Compiled, Compiler, Rooted, Sym, halves, hash_of, public};
use crate::transcript::Transcript;
use std::time::Instant;

/// What the transcript of a node's proof begins from.
const WHAT: &[u8] = b"node";

/// How many words a hash is.
const WORDS: usize = 8;

/// What every node is like: the parameters that it is proven with, how
/// many rows its two tables have, and how high the set is.
pub struct Nodes {
	template: Params,
	machine: usize,
	hashes: usize,
	set: usize,
	circuits: (Circuit, Circuit),
}

/// What a node states.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Said {
	pub set: Digest,
	pub begin: Digest,
	pub end: Digest,
}

impl Said {
	/// The three hashes, as the six elements that are hashed.
	fn elements(&self) -> Vec<F> {
		let all = [self.set, self.begin, self.end];
		all.iter().flat_map(halves).collect()
	}

	/// The hash of the three: what the machine's public elements are.
	pub fn hash(&self) -> Digest {
		hash_of(&self.elements())
	}
}

/// The set of the programs that a join takes: a tree of their names.
pub struct Set {
	names: Vec<Digest>,
	tree: Tree,
}

impl Set {
	/// The set of `names`, as a tree of `2^height` leaves: those that
	/// no name is at are of a name of nothing, which no program has.
	pub fn new(height: usize, names: &[Digest]) -> Self {
		assert!(
			names.len() <= 1 << height,
			"more names than the set has places"
		);
		let mut all = names.to_vec();
		all.resize(1 << height, [0; 32]);
		let word: Vec<F> = all.iter().flat_map(halves).collect();
		Self {
			names: names.to_vec(),
			tree: Tree::new(&word, 2),
		}
	}

	/// The root: what a node states of the set.
	pub fn root(&self) -> Digest {
		self.tree.root()
	}

	/// Where `name` is in the set, and the hashes beside the way up
	/// from it: nothing, if it is not in the set.
	pub fn way(&self, name: &Digest) -> Option<(u32, Vec<Digest>)> {
		let place = self.names.iter().position(|held| held == name)?;
		Some((place as u32, self.tree.open(&[place])))
	}
}

/// A kind of leaf: what a proof of it is made with and of, and the
/// state that its transcript begins from. The public values of the
/// first table are where the leaf begins and where it ends, eight
/// words each, and no other table has any.
pub struct Leaf<'a> {
	pub template: &'a Params,
	pub stated: &'a [Stated<'a>],
	pub programs: Option<Digest>,
	pub state: Digest,
}

/// A node, as a join is given it: its proof, its name, and where it
/// begins and ends.
pub struct Child<'a> {
	pub proof: &'a Proof,
	pub name: Digest,
	pub begin: Digest,
	pub end: Digest,
}

/// The hash whose words are `words`.
fn digest(words: &[u32]) -> Digest {
	let mut digest = [0; 32];
	for (four, word) in digest.chunks_exact_mut(4).zip(words) {
		four.copy_from_slice(&word.to_le_bytes());
	}
	digest
}

/// The element whose four words are `words`, each of which the machine
/// has as a value.
fn element(alg: &mut Compiler, words: &[Sym]) -> Sym {
	let mut whole = words[0];
	for (at, word) in words.iter().enumerate().skip(1) {
		let moved = Sym::Const(F(1 << (32 * at)));
		whole = alg.add_mul(&whole, &moved, word);
	}
	whole
}

impl Nodes {
	/// Nodes that are proven with `template`, of `2^machine` rows of
	/// the machine and `2^hashes` of hashing, for sets of `2^set`
	/// names.
	pub fn new(template: Params, machine: usize, hashes: usize, set: usize) -> Self {
		Self {
			template,
			machine,
			hashes,
			set,
			circuits: (machine::circuit(), hashes::circuit()),
		}
	}

	/// The state that the transcript of a node's proof begins from.
	fn state(&self) -> Digest {
		Transcript::new(WHAT).state()
	}

	/// What is said of a node's two tables, when the machine's public
	/// values are `public`.
	fn stated<'a>(&'a self, public: &'a [u32]) -> [Stated<'a>; 2] {
		let machine = Stated {
			circuit: &self.circuits.0,
			rows: self.machine,
			public,
		};
		let hashes = Stated {
			circuit: &self.circuits.1,
			rows: self.hashes,
			public: &[],
		};
		[machine, hashes]
	}

	/// The tables of a node, from the rows that its checks left: of the
	/// node's size, which they must go in.
	fn finish(&self, compiler: Compiler, stated: Digest) -> Compiled {
		let compiled = compiler.finish_sized(stated, self.machine, self.hashes);
		assert!(
			compiled.log_rows() == (self.machine, self.hashes),
			"more rows than a node has: {:?}",
			compiled.used()
		);
		compiled
	}

	/// The tables of a wrap of a leaf of the kind `leaf`.
	///
	/// With `shown`, they are of the proof that it gives, and state the
	/// set that it gives. There is nothing if the proof is seen not to
	/// be one as the check runs: one that is not, and is not seen not
	/// to be, leaves rows that do not hold. With nothing shown, the
	/// tables are of nothing, and are wanted for their programs, which
	/// are those of every wrap of a leaf of this kind.
	pub fn wrap(&self, leaf: &Leaf, shown: Option<(&Proof, &Digest)>) -> Option<Compiled> {
		let words = leaf.stated.iter().map(|table| table.public.len());
		assert!(
			words.eq([2 * WORDS]
				.into_iter()
				.chain(vec![0; leaf.stated.len() - 1])),
			"a leaf that does not say where it begins and ends, and no more"
		);
		let mut compiler = Compiler::new(leaf.state);
		let alg = &mut compiler;
		let programs = leaf.programs.as_ref().map(Rooted::fixed);
		let proof = shown.map(|(proof, _)| proof);
		let public = alg.check(leaf.template, leaf.stated, programs.as_ref(), proof)?;
		// Where the leaf begins and ends, as the check took it in: a
		// value to a word, which are made the halves of the two hashes.
		let mut ends = Vec::with_capacity(4);
		for four in public[0].chunks(4) {
			ends.push(element(alg, four));
		}
		let said = Said {
			set: shown.map_or([0; 32], |(_, set)| *set),
			begin: digest(&leaf.stated[0].public[..WORDS]),
			end: digest(&leaf.stated[0].public[WORDS..]),
		};
		// What the wrap states: the set, which is whatever was given,
		// and the two hashes, which are the leaf's.
		let (taken, hash) = alg.hash(&said.elements());
		for (taken, held) in taken[2..].iter().zip(&ends) {
			alg.same(taken, held)?;
		}
		let stated = alg.state(&hash);
		Some(self.finish(compiler, stated))
	}

	/// The tables of a step: of a node, and of a leaf of the kind
	/// `leaf` that begins where the node ends. It is how a chain's
	/// proof goes on by a block: the node is the chain's proof as it
	/// was, and the leaf the block's.
	///
	/// With `shown`, they are of the set, the node and the leaf's proof
	/// that it gives. There is nothing if the node's name is not in the
	/// set, or a proof is seen not to be one as its check runs: what
	/// is not as it should be, and is not seen not to be, leaves rows
	/// that do not hold. With nothing shown, the tables are of nothing,
	/// and are wanted for their programs, which are those of every
	/// step with a leaf of this kind.
	///
	/// The node may be of any program of the set: a wrap, a join or a
	/// step. So the first block of a chain is wrapped, and each after
	/// it is a step from the proof before.
	pub fn step(&self, leaf: &Leaf, shown: Option<(&Set, Child, &Proof)>) -> Option<Compiled> {
		let words = leaf.stated.iter().map(|table| table.public.len());
		assert!(
			words.eq([2 * WORDS]
				.into_iter()
				.chain(vec![0; leaf.stated.len() - 1])),
			"a leaf that does not say where it begins and ends, and no more"
		);
		let mut compiler = Compiler::new(self.state());
		let alg = &mut compiler;
		let set = shown.as_ref().map_or([0; 32], |(set, ..)| set.root());
		let child = shown.as_ref().map(|(_, child, _)| child);
		// What the node states: the three hashes are given, and their
		// hash is made. Its name is in the set that it states.
		let said = Said {
			set,
			begin: child.map_or([0; 32], |child| child.begin),
			end: child.map_or([0; 32], |child| child.end),
		};
		let (had, hash) = alg.hash(&said.elements());
		let root = Rooted::held([had[0], had[1]], set);
		let (name, place, siblings) = match &shown {
			Some((set, child, _)) => {
				let (place, siblings) = set.way(&child.name)?;
				(child.name, place, siblings)
			}
			None => ([0; 32], 0, vec![[0; 32]; self.set]),
		};
		assert!(siblings.len() == self.set, "a set of another height");
		let name = alg.member(&name, place, &siblings, &root);
		// Its proof verifies against its name, and states the hash of
		// the three.
		let stated = public(&said.hash());
		alg.begin(self.state());
		let proof = child.map(|child| child.proof);
		let checked = alg.check(&self.template, &self.stated(&stated), Some(&name), proof)?;
		for (four, half) in checked[0].chunks(4).zip(hash.halves()) {
			let whole = element(alg, four);
			alg.same(&whole, &half)?;
		}
		// The leaf: its proof verifies against the program that is
		// this step's own to know, and where it begins and ends is as
		// the check took it in.
		alg.begin(leaf.state);
		let programs = leaf.programs.as_ref().map(Rooted::fixed);
		let proof = shown.as_ref().map(|(.., proof)| *proof);
		let checked = alg.check(leaf.template, leaf.stated, programs.as_ref(), proof)?;
		let mut ends = Vec::with_capacity(4);
		for four in checked[0].chunks(4) {
			ends.push(element(alg, four));
		}
		// The node ends where the leaf begins.
		for at in 0..2 {
			alg.same(&had[4 + at], &ends[at])?;
		}
		// What the step states: the set, the node's beginning, and the
		// leaf's end.
		let said = Said {
			set,
			begin: said.begin,
			end: digest(&leaf.stated[0].public[WORDS..]),
		};
		let (taken, hash) = alg.hash(&said.elements());
		let held = had[..4].iter().chain(&ends[2..]);
		for (taken, held) in taken.iter().zip(held) {
			alg.same(taken, held)?;
		}
		let stated = alg.state(&hash);
		Some(self.finish(compiler, stated))
	}

	/// The tables of a join of two nodes.
	///
	/// With `shown`, they are of the two nodes that it gives, the first
	/// of which ends where the second begins, and of the set that it
	/// gives. There is nothing if a name is not in the set, or a proof
	/// is seen not to be one as its check runs: what is not as it
	/// should be, and is not seen not to be, leaves rows that do not
	/// hold. With nothing shown, the tables are of nothing, and are
	/// wanted for their programs, which are those of every join.
	pub fn join(&self, shown: Option<(&Set, [Child; 2])>) -> Option<Compiled> {
		self.join_of([self, self], shown)
	}

	/// The same, of two nodes that are each of the kind that `kinds`
	/// gives for it, which need not be this kind: a tree may have
	/// smaller nodes lower down. A join for other kinds of children is
	/// another program.
	pub fn join_of(
		&self,
		kinds: [&Nodes; 2],
		shown: Option<(&Set, [Child; 2])>,
	) -> Option<Compiled> {
		let mut compiler = Compiler::new(self.state());
		let alg = &mut compiler;
		let set = shown.as_ref().map_or([0; 32], |(set, _)| set.root());
		let mut had = Vec::with_capacity(2);
		for which in 0..2 {
			let child = shown.as_ref().map(|(_, children)| &children[which]);
			// What the node states: the three hashes are given, and
			// their hash is made.
			let said = Said {
				set,
				begin: child.map_or([0; 32], |child| child.begin),
				end: child.map_or([0; 32], |child| child.end),
			};
			let (taken, hash) = alg.hash(&said.elements());
			// Its name is in the set that it states.
			let root = Rooted::held([taken[0], taken[1]], set);
			let (name, place, siblings) = match &shown {
				Some((set, children)) => {
					let (place, siblings) = set.way(&children[which].name)?;
					(children[which].name, place, siblings)
				}
				None => ([0; 32], 0, vec![[0; 32]; self.set]),
			};
			assert!(siblings.len() == self.set, "a set of another height");
			let name = alg.member(&name, place, &siblings, &root);
			// Its proof verifies against its name, and states the hash
			// of the three.
			let (kind, public) = (kinds[which], public(&said.hash()));
			alg.begin(kind.state());
			let proof = child.map(|child| child.proof);
			let stated = kind.stated(&public);
			let public = alg.check(&kind.template, &stated, Some(&name), proof)?;
			for (four, half) in public[0].chunks(4).zip(hash.halves()) {
				let whole = element(alg, four);
				alg.same(&whole, &half)?;
			}
			had.push(taken);
		}
		// One set: and the first ends where the second begins.
		for at in 0..2 {
			alg.same(&had[0][at], &had[1][at])?;
			alg.same(&had[0][4 + at], &had[1][2 + at])?;
		}
		// What the join states: the set, the first's beginning, and the
		// second's end.
		let said = Said {
			set,
			begin: shown
				.as_ref()
				.map_or([0; 32], |(_, children)| children[0].begin),
			end: shown
				.as_ref()
				.map_or([0; 32], |(_, children)| children[1].end),
		};
		let (taken, hash) = alg.hash(&said.elements());
		let held = had[0][..4].iter().chain(&had[1][4..]);
		for (taken, held) in taken.iter().zip(held) {
			alg.same(taken, held)?;
		}
		let stated = alg.state(&hash);
		Some(self.finish(compiler, stated))
	}

	/// The name of the program of the tables `compiled`: which goes by
	/// what they check, and by nothing that a proof holds.
	pub fn name(&self, compiled: &Compiled) -> Digest {
		let tables = compiled.tables();
		commit_programs(&self.template, &tables.both()).root()
	}

	/// Proves the tables `compiled`: the proof, and the name that it is
	/// to be checked against.
	pub fn prove(&self, compiled: &Compiled) -> (Proof, Digest) {
		self.prove_timed(compiled, &mut Vec::new())
	}

	/// The same, with how long each part took put in `timed`.
	pub fn prove_timed(&self, compiled: &Compiled, timed: &mut Vec<Timed>) -> (Proof, Digest) {
		let began = Instant::now();
		let tables = compiled.tables();
		timed.push(("the rows", began.elapsed()));
		let began = Instant::now();
		let both = tables.both();
		let programs = commit_programs(&self.template, &both);
		timed.push(("the programs' commitment", began.elapsed()));
		let mut transcript = Transcript::new(WHAT);
		let (template, programs) = (&self.template, Some(&programs));
		let proof = argument::prove_timed(template, &both, programs, &mut transcript, timed);
		(proof, programs.map_or([0; 32], |programs| programs.root()))
	}

	/// Whether `proof` is a proof of a node whose program's name is
	/// `name`, and which states `said`.
	pub fn verify(&self, name: &Digest, said: &Said, proof: &Proof) -> bool {
		let public = public(&said.hash());
		let stated = self.stated(&public);
		let mut transcript = Transcript::new(WHAT);
		argument::verify(&self.template, &stated, Some(name), proof, &mut transcript)
	}
}

#[cfg(test)]
mod test {
	use crate::argument::{Proof, Stated, prove, verify};
	use crate::circuit::{Circuit, Concrete, Ctx, Symbolic, Table, balanced};
	use crate::commit::Params;
	use crate::hash::Digest;
	use crate::merkle;
	use crate::node::{Child, Leaf, Nodes, Said, Set, WORDS, digest};
	use crate::random::Rng;
	use crate::recursion::{Compiled, Compiler, halves, public};
	use crate::transcript::Transcript;

	/// Parameters for a test: small, and with no work asked.
	fn small() -> Params {
		Params {
			variables: 0,
			log_rate: 1,
			arity: 2,
			last: 1,
			join: None,
			queries: 3,
			query_bits: 0,
			round_bits: 0,
		}
	}

	/// The circuit of a leaf that says nothing but where it begins and
	/// ends: a row is two additions of words of no pattern.
	fn row<C: Ctx>(c: &mut C) {
		let (a, b) = (c.free(), c.free());
		let sum = c.add(&a, &b);
		let turned = c.rotr(&sum, 3);
		c.add(&turned, &a);
	}

	fn circuit() -> Circuit {
		let mut symbolic = Symbolic::new();
		row(&mut symbolic);
		symbolic.finish(0, 2 * WORDS)
	}

	/// A leaf of four rows that begins at `begin` and ends at `end`:
	/// its rows and its public values.
	fn leaf(begin: u8, end: u8) -> (Vec<u32>, Vec<u32>) {
		let mut rng = Rng::from_seed(&[begin; 32]);
		let mut words = Vec::new();
		for _ in 0..4 {
			let free = [
				u32::from_le_bytes(rng.bytes()),
				u32::from_le_bytes(rng.bytes()),
			];
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			row(&mut concrete);
			words.extend(concrete.words);
		}
		let stated = public(&at(begin)).into_iter().chain(public(&at(end)));
		(words, stated.collect())
	}

	/// A hash for a place in a run of leaves.
	fn at(place: u8) -> Digest {
		[place.wrapping_mul(37).wrapping_add(1); 32]
	}

	/// The proof of a leaf, and the state that its transcript began
	/// from.
	fn proven(circuit: &Circuit, words: &[u32], stated: &[u32]) -> (Proof, Digest) {
		let table = Table {
			circuit,
			words,
			program: &[],
			public: stated,
		};
		let mut transcript = Transcript::new(b"leaf");
		let state = transcript.state();
		let proof = prove(&small(), &[table], None, &mut transcript);
		let mut checking = Transcript::new(b"leaf");
		assert!(verify(
			&small(),
			&[Stated::of(&table)],
			None,
			&proof,
			&mut checking
		));
		(proof, state)
	}

	/// Whether the tables satisfy their circuits, and what they send is
	/// what they receive.
	fn holds(compiled: &Compiled) -> bool {
		let tables = compiled.tables();
		let both = tables.both();
		both.iter().all(|table| table.broken().is_none()) && balanced(&both)
	}

	#[test]
	fn node_said() {
		// What a node states is a hash of the three, each in its place.
		let said = Said {
			set: [1; 32],
			begin: [2; 32],
			end: [3; 32],
		};
		let all = [said.set, said.begin, said.end].concat();
		let bytes: Vec<u8> = said.elements().iter().flat_map(|e| e.to_bytes()).collect();
		assert_eq!(bytes, all);
		let others = [
			Said {
				set: [4; 32],
				..said
			},
			Said {
				begin: [4; 32],
				..said
			},
			Said {
				end: [4; 32],
				..said
			},
			Said {
				begin: said.end,
				end: said.begin,
				..said
			},
		];
		assert!(others.iter().all(|other| other.hash() != said.hash()));
		assert_eq!(digest(&public(&said.hash())), said.hash());
	}

	#[test]
	fn node_set() {
		// Each name of a set has a way up to its root: and no other
		// has.
		let names: Vec<Digest> = (1..=5).map(|at| [at; 32]).collect();
		let set = Set::new(3, &names);
		for (at, name) in names.iter().enumerate() {
			let (place, siblings) = set.way(name).unwrap();
			assert_eq!((place as usize, siblings.len()), (at, 3));
			let leaf = merkle::leaf(&halves(name));
			assert!(merkle::verify(&set.root(), 3, &[(at, leaf)], &siblings));
		}
		assert!(set.way(&[6; 32]).is_none());
		assert!(set.way(&[0; 32]).is_none());
		// Another name, or the names in another order, is another set.
		let mut other = names.clone();
		other.swap(0, 1);
		assert_ne!(Set::new(3, &other).root(), set.root());
		assert_ne!(Set::new(3, &names[..4]).root(), set.root());
		assert_ne!(Set::new(4, &names).root(), set.root());
		// A set of one name, with no way to climb.
		let alone = Set::new(0, &names[..1]);
		assert_eq!(alone.way(&names[0]), Some((0, Vec::new())));
		assert_eq!(alone.root(), merkle::leaf(&halves(&names[0])));
	}

	#[test]
	#[should_panic(expected = "more names than the set has places")]
	fn node_set_full() {
		Set::new(1, &[[1; 32], [2; 32], [3; 32]]);
	}

	/// Nodes of a size that one check of the tests' leaves goes in: but
	/// not two checks of such nodes.
	fn wraps() -> Nodes {
		Nodes::new(small(), 15, 7, 2)
	}

	/// The kind of the tests' leaves, when one states `stated`.
	fn kind<'a>(said: &'a [Stated<'a>], template: &'a Params) -> Leaf<'a> {
		Leaf {
			template,
			stated: said,
			programs: None,
			state: Transcript::new(b"leaf").state(),
		}
	}

	#[test]
	fn node_wrap() {
		// A wrap of a leaf: tables of the node's size that hold, and
		// state the set that was given and where the leaf begins and
		// ends.
		let (nodes, template) = (wraps(), small());
		let circuit = circuit();
		let (words, stated) = leaf(3, 4);
		let (proof, state) = proven(&circuit, &words, &stated);
		let said = [Stated {
			circuit: &circuit,
			rows: 2,
			public: &stated,
		}];
		let kind = kind(&said, &template);
		assert_eq!(kind.state, state);
		let set = [9; 32];
		let made = nodes.wrap(&kind, Some((&proof, &set))).unwrap();
		assert!(holds(&made));
		assert_eq!(made.log_rows(), (15, 7));
		let states = Said {
			set,
			begin: at(3),
			end: at(4),
		};
		assert_eq!(made.stated(), states.hash());
		assert_eq!(made.tables().public, public(&states.hash()));
		// The programs are those of a wrap of any leaf of this kind,
		// for any set: and are made from the kind alone.
		let (other_words, other_stated) = leaf(5, 6);
		let (other_proof, _) = proven(&circuit, &other_words, &other_stated);
		let other_said = [Stated {
			public: &other_stated,
			..said[0]
		}];
		let other_kind = self::kind(&other_said, &template);
		let other = nodes
			.wrap(&other_kind, Some((&other_proof, &[8; 32])))
			.unwrap();
		assert_eq!(other.programs(), made.programs());
		assert_eq!(nodes.wrap(&kind, None).unwrap().programs(), made.programs());
		// A leaf that is said to end elsewhere than its proof is of:
		// nothing, or rows that do not hold.
		let wrong = nodes.wrap(&other_kind, Some((&proof, &set)));
		assert!(wrong.is_none_or(|made| !holds(&made)));
	}

	#[test]
	#[should_panic(expected = "a leaf that does not say where it begins and ends")]
	fn node_wrap_other_leaf() {
		let mut symbolic = Symbolic::new();
		row(&mut symbolic);
		let circuit = symbolic.finish(0, 0);
		let said = [Stated {
			circuit: &circuit,
			rows: 2,
			public: &[],
		}];
		let kind = Leaf {
			template: &small(),
			stated: &said,
			programs: None,
			state: [0; 32],
		};
		Nodes::new(small(), 15, 8, 2).wrap(&kind, None);
	}

	#[test]
	#[should_panic(expected = "more rows than a node has")]
	fn node_wrap_small() {
		let circuit = circuit();
		let stated = [0; 2 * WORDS];
		let said = [Stated {
			circuit: &circuit,
			rows: 2,
			public: &stated,
		}];
		let kind = Leaf {
			template: &small(),
			stated: &said,
			programs: None,
			state: [0; 32],
		};
		Nodes::new(small(), 10, 8, 2).wrap(&kind, None);
	}

	#[test]
	fn node_lists() {
		// What the bus of a node goes by, and does not itself check: a
		// list is one element on it, each of its own under a power of a
		// challenge, so that a list and the same list with nothing after
		// it are one. That is sound where every list is as long as every
		// other, as every list of a node's two tables is: a place and
		// what is there.
		let nodes = Nodes::new(small(), 4, 2, 0);
		for circuit in [&nodes.circuits.0, &nodes.circuits.1] {
			let lists = [&circuit.sends, &circuit.receives, &circuit.public_sends];
			let lists = lists.into_iter().flatten();
			assert!(lists.clone().count() > 0);
			assert!(lists.into_iter().all(|list| list.len() == 2));
		}
	}

	#[test]
	fn node_proven() {
		// A node's proof is checked against its name and what it
		// states: here of tables that check nothing, and only state.
		let nodes = Nodes::new(small(), 4, 2, 0);
		let said = Said {
			set: [1; 32],
			begin: [2; 32],
			end: [3; 32],
		};
		let tables = |said: &Said| {
			let mut compiler = Compiler::new([0; 32]);
			let (_, hash) = compiler.hash(&said.elements());
			let stated = compiler.state(&hash);
			nodes.finish(compiler, stated)
		};
		let made = tables(&said);
		assert!(holds(&made));
		assert_eq!(made.log_rows(), (4, 2));
		let (proof, name) = nodes.prove(&made);
		assert_eq!(name, nodes.name(&made));
		assert!(nodes.verify(&name, &said, &proof));
		// It is a proof of that and nothing else, for that program and
		// no other.
		let other = Said {
			end: [4; 32],
			..said
		};
		assert!(!nodes.verify(&name, &other, &proof));
		assert!(!nodes.verify(&[7; 32], &said, &proof));
		// The name is the program's, whatever is stated.
		assert_eq!(nodes.name(&tables(&other)), name);
		// Nodes of another size are not these.
		assert!(!Nodes::new(small(), 5, 2, 0).verify(&name, &said, &proof));
	}

	/// The nodes of the tests of joins: of a size that a join of two
	/// such goes in, and so of two of the smaller.
	fn nodes() -> Nodes {
		Nodes::new(small(), 18, 12, 2)
	}

	#[test]
	fn node_join_shape() {
		// The join's tables, from the shape of a node alone: they go in
		// a node, and are the same each time.
		let nodes = nodes();
		let made = nodes.join(None).unwrap();
		assert_eq!(made.log_rows(), (18, 12));
		assert_eq!(made.used(), JOIN, "what a join takes has changed");
	}

	/// How many rows of the machine and of the hash table a join of two
	/// of the tests' nodes takes.
	const JOIN: (usize, usize) = (192_646, 3_788);

	#[test]
	#[ignore = "slow: the join of two nodes of the size that a chain's are"]
	fn node_full_size() {
		// What the join takes at the main network's level, counted with
		// no proof made: of two nodes of its own size, which is what
		// makes one join do for every level; and of two of half that.
		let template = Params::proven(0, 2, 124);
		let nodes = Nodes::new(template, 19, 16, 5);
		let own = nodes.join(None).unwrap();
		assert_eq!(own.log_rows(), (19, 16));
		let halved = Nodes::new(template, 18, 15, 5);
		let lower = nodes.join_of([&halved, &halved], None).unwrap();
		println!("a join of two of its own size: {:?}", own.used());
		println!("a join of two of half its size: {:?}", lower.used());
		assert_eq!(
			[own.used(), lower.used()],
			FULL,
			"what a join takes has changed"
		);
		// Two of half the size do not go in half the size.
		assert!(lower.used().0 > 1 << 18 && lower.used().1 > 1 << 15);
	}

	/// How many rows of the machine and of the hash table the join
	/// takes at the main network's level: of two nodes of `2^19` and
	/// `2^16` rows, and of two of `2^18` and `2^15`.
	const FULL: [(usize, usize); 2] = [(383_062, 35_682), (369_210, 33_612)];

	#[test]
	#[ignore = "slow, and some gigabytes: a node of the size that a chain's are, proven"]
	fn node_full_proven() {
		// A wrap at the main network's level, of the size that every
		// node there is: proven, and its proof checked. How long it
		// takes and how much room is what this is run to see.
		let template = Params::proven(0, 2, 124);
		let nodes = Nodes::new(template, 19, 16, 5);
		let circuit = circuit();
		let (words, stated) = leaf(3, 4);
		let table = Table {
			circuit: &circuit,
			words: &words,
			program: &[],
			public: &stated,
		};
		let mut transcript = Transcript::new(b"leaf");
		let proof = prove(&template, &[table], None, &mut transcript);
		let said = [Stated::of(&table)];
		let began = std::time::Instant::now();
		let made = nodes
			.wrap(&kind(&said, &template), Some((&proof, &[9; 32])))
			.unwrap();
		println!(
			"a wrap takes {:?} rows: made in {:?}",
			made.used(),
			began.elapsed()
		);
		let began = std::time::Instant::now();
		let mut timed = Vec::new();
		let (proof, name) = nodes.prove_timed(&made, &mut timed);
		for (part, took) in &timed {
			println!("  {part}: {took:.2?}");
		}
		let (took, opening) = (began.elapsed(), &proof.opening);
		println!("proven in {took:?}: an opening of {} bytes", opening.size());
		let leaves: Vec<usize> = opening
			.leaves
			.iter()
			.map(|leaves| 16 * leaves.len())
			.collect();
		let paths: Vec<usize> = opening.paths.iter().map(|path| 32 * path.len()).collect();
		let joined = (16 * opening.joined.len(), 32 * opening.joined_path.len());
		println!("of which leaves {leaves:?}, paths {paths:?}, what joins {joined:?}");
		let states = Said {
			set: [9; 32],
			begin: at(3),
			end: at(4),
		};
		let began = std::time::Instant::now();
		assert!(nodes.verify(&name, &states, &proof));
		println!("checked in {:?}", began.elapsed());
		let other = Said {
			end: at(5),
			..states
		};
		assert!(!nodes.verify(&name, &other, &proof));
	}

	#[test]
	#[ignore = "slow: a leaf wrapped, and steps from it, each proven"]
	fn node_stepped() {
		// A chain's proof, a block at a time: the first leaf wrapped,
		// and each after it a step from the proof before.
		let (nodes, template) = (nodes(), self::small());
		let circuit = circuit();
		let nothing = [0; 2 * WORDS];
		let shape = [Stated {
			circuit: &circuit,
			rows: 2,
			public: &nothing,
		}];
		let wrap_name = nodes.name(&nodes.wrap(&kind(&shape, &template), None).unwrap());
		let shaped = nodes.step(&kind(&shape, &template), None).unwrap();
		let step_name = nodes.name(&shaped);
		assert_ne!(wrap_name, step_name);
		let set = Set::new(2, &[wrap_name, step_name]);
		let states = |begin: u8, end: u8| Said {
			set: set.root(),
			begin: at(begin),
			end: at(end),
		};
		// The first leaf, wrapped.
		let (words, stated) = leaf(0, 1);
		let (proof, _) = proven(&circuit, &words, &stated);
		let said = [Stated {
			public: &stated,
			..shape[0]
		}];
		let made = nodes
			.wrap(&kind(&said, &template), Some((&proof, &set.root())))
			.unwrap();
		let (first, name) = nodes.prove(&made);
		assert_eq!(name, wrap_name);
		// A step from a node that ends at `from`, by a leaf from there
		// to `to`: its tables, if there are any.
		let step = |node: &Proof, name: Digest, began: u8, from: u8, leaf_from: u8, to: u8| {
			let (words, stated) = leaf(leaf_from, to);
			let (proof, _) = proven(&circuit, &words, &stated);
			let said = [Stated {
				public: &stated,
				..shape[0]
			}];
			let child = Child {
				proof: node,
				name,
				begin: at(began),
				end: at(from),
			};
			nodes.step(&kind(&said, &template), Some((&set, child, &proof)))
		};
		let made = step(&first, wrap_name, 0, 1, 1, 2).unwrap();
		assert!(holds(&made));
		assert_eq!(made.programs(), shaped.programs());
		assert_eq!(made.stated(), states(0, 2).hash());
		let (second, name) = nodes.prove(&made);
		assert_eq!(name, step_name);
		assert!(nodes.verify(&name, &states(0, 2), &second));
		// It is a proof of that run and no other, under that name and
		// no other.
		assert!(!nodes.verify(&name, &states(0, 1), &second));
		assert!(!nodes.verify(&name, &states(1, 2), &second));
		assert!(!nodes.verify(&wrap_name, &states(0, 2), &second));
		// And a step from a step.
		let made = step(&second, step_name, 0, 2, 2, 3).unwrap();
		assert!(holds(&made));
		let (third, name) = nodes.prove(&made);
		assert_eq!(name, step_name);
		assert!(nodes.verify(&name, &states(0, 3), &third));

		// A leaf that does not begin where the node ends: no tables, or
		// tables that do not hold.
		let apart = step(&second, step_name, 0, 2, 3, 4);
		assert!(apart.is_none_or(|made| !holds(&made)));
		// A node that is said to end elsewhere than it does, or to be
		// of another program, or of one that is not in the set.
		let elsewhere = step(&second, step_name, 0, 3, 3, 4);
		assert!(elsewhere.is_none_or(|made| !holds(&made)));
		let other = step(&second, wrap_name, 0, 2, 2, 3);
		assert!(other.is_none_or(|made| !holds(&made)));
		assert!(step(&second, [7; 32], 0, 2, 2, 3).is_none());
	}

	#[test]
	#[ignore = "slow: leaves wrapped, joined, and the joins joined, each proven"]
	fn node_joined() {
		let (nodes, template) = (nodes(), self::small());
		let circuit = circuit();
		// The programs, from shapes alone: the wrap of this kind of
		// leaf, and the join. They are the set.
		let nothing = [0; 2 * WORDS];
		let shape = [Stated {
			circuit: &circuit,
			rows: 2,
			public: &nothing,
		}];
		let wrap_name = nodes.name(&nodes.wrap(&kind(&shape, &template), None).unwrap());
		let shaped = nodes.join(None).unwrap();
		let join_name = nodes.name(&shaped);
		assert_ne!(wrap_name, join_name);
		let set = Set::new(2, &[wrap_name, join_name]);
		let states = |set: &Set, begin: u8, end: u8| Said {
			set: set.root(),
			begin: at(begin),
			end: at(end),
		};

		// Four leaves in a run, each wrapped and the wrap proven.
		let wrapped = |begin: u8, end: u8, set: &Set| {
			let (words, stated) = leaf(begin, end);
			let (proof, _) = proven(&circuit, &words, &stated);
			let said = [Stated {
				public: &stated,
				..shape[0]
			}];
			let kind = kind(&said, &template);
			let made = nodes.wrap(&kind, Some((&proof, &set.root()))).unwrap();
			assert!(holds(&made));
			let (proof, name) = nodes.prove(&made);
			assert_eq!(name, wrap_name);
			assert!(nodes.verify(&name, &states(set, begin, end), &proof));
			// It is a proof of that and nothing else.
			assert!(!nodes.verify(&name, &states(set, begin, end + 1), &proof));
			assert!(!nodes.verify(&join_name, &states(set, begin, end), &proof));
			proof
		};
		let wraps: Vec<Proof> = (0..4).map(|at| wrapped(at, at + 1, &set)).collect();
		let child = |proof, name, begin: u8, end: u8| Child {
			proof,
			name,
			begin: at(begin),
			end: at(end),
		};
		let wrap = |which: u8| child(&wraps[which as usize], wrap_name, which, which + 1);
		let join = |set: &Set, pair: [Child; 2]| nodes.join(Some((set, pair)));

		// Two joined: tables that hold, of the join's program, that
		// state the run of both. And the proof of them is a node's.
		let joined = |pair: [Child; 2], begin: u8, end: u8| {
			let made = join(&set, pair).unwrap();
			assert!(holds(&made));
			assert_eq!(made.programs(), shaped.programs());
			assert_eq!(made.stated(), states(&set, begin, end).hash());
			let (proof, name) = nodes.prove(&made);
			assert_eq!(name, join_name);
			assert!(nodes.verify(&name, &states(&set, begin, end), &proof));
			proof
		};
		let first = joined([wrap(0), wrap(1)], 0, 2);
		// It is a proof of that run and no other, under that name and
		// no other, for that set and no other.
		assert!(!nodes.verify(&join_name, &states(&set, 0, 1), &first));
		assert!(!nodes.verify(&join_name, &states(&set, 1, 2), &first));
		assert!(!nodes.verify(&wrap_name, &states(&set, 0, 2), &first));
		let other = Set::new(2, &[join_name, wrap_name]);
		assert!(!nodes.verify(&join_name, &states(&other, 0, 2), &first));

		// A join's children are nodes of either kind: a join and a
		// wrap, and two joins.
		let longer = joined([child(&first, join_name, 0, 2), wrap(2)], 0, 3);
		let second = joined([wrap(2), wrap(3)], 2, 4);
		let pair = [
			child(&first, join_name, 0, 2),
			child(&second, join_name, 2, 4),
		];
		joined(pair, 0, 4);

		// What a join does not take: nothing, or rows that do not hold.
		let refused =
			|set: &Set, pair: [Child; 2]| join(set, pair).is_none_or(|made| !holds(&made));
		// Two that do not follow one another: wraps, and joins.
		assert!(refused(&set, [wrap(1), wrap(0)]));
		assert!(refused(&set, [wrap(0), wrap(2)]));
		let pair = [
			child(&longer, join_name, 0, 3),
			child(&second, join_name, 2, 4),
		];
		assert!(refused(&set, pair));
		// A node that is said to state what it does not.
		let pair = [wrap(0), child(&wraps[2], wrap_name, 1, 3)];
		assert!(refused(&set, pair));
		let pair = [child(&first, join_name, 0, 3), wrap(3)];
		assert!(refused(&set, pair));
		// A node under another name than its own.
		let pair = [child(&wraps[0], join_name, 0, 1), wrap(1)];
		assert!(refused(&set, pair));
		let pair = [child(&first, wrap_name, 0, 2), wrap(2)];
		assert!(refused(&set, pair));
		// A name that the set has not.
		let without = Set::new(2, &[join_name]);
		assert!(join(&without, [wrap(0), wrap(1)]).is_none());
		// A set that the nodes were not held to, though it has their
		// names.
		assert!(refused(&other, [wrap(0), wrap(1)]));
		// Two nodes that were held to two sets.
		let elsewhere = wrapped(1, 2, &other);
		let pair = [wrap(0), child(&elsewhere, wrap_name, 1, 2)];
		assert!(refused(&set, pair));
	}
}
