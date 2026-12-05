//! A proof checked by tables: the code that checks a proof
//! ([`crate::argument`]), run so that it leaves the rows of two tables,
//! the machine's ([`crate::machine`]) and the hash table's
//! ([`crate::hashes`]). A proof of those rows is a proof that the
//! first proof was checked and found good.
//!
//! # How
//!
//! The checking code is written over an arithmetic, a transcript and
//! what shows it the leaves of trees, none of which it names
//! ([`crate::alg`]). Here are the three that make tables:
//!
//! - **The arithmetic** ([`Compiler`]): a value is a constant, or the
//!   result of a row of the machine. To add or to multiply is to add a
//!   row; to find two values the same is to add one whose result must
//!   be nothing.
//! - **The transcript** ([`Scripted`]): each step is rows of the hash
//!   table. What is taken in, and each challenge, is a value that the
//!   hash table sends to the machine.
//! - **The leaves** ([`Leafed`]): each query's leaf and its way up are
//!   rows of the hash table, a query's own, however many leaves two
//!   queries share. The entries go to the machine, and so does the
//!   root that the way comes to, which the machine finds to be the
//!   root that was taken in.
//!
//! # What is whose
//!
//! Everything that is hashed is in the hash table, and everything that
//! is computed with is in the machine: what is both goes from the one
//! to the other on the bus, under an address that the two programs
//! agree on. The machine never has a value's bits. Where a query's
//! place is needed as bits (which entry of a leaf a value was folded
//! to), the hash table shows the place with one bit fewer and with
//! one more, and a bit is what the two differ by.
//!
//! # The programs
//!
//! Which rows there are, and what each reads and sends, goes by the
//! shape of the proof that is checked and by none of its values: so
//! the two programs are the same for every proof of that shape. They
//! are made with no proof at all, from what a proof's shape is to be
//! ([`compile`] with none): to have the programs of the tables that
//! check a kind of proof, no proof of that kind has to be made.
//!
//! # What the tables state
//!
//! The tables check some proof. Which, is their public values: the
//! two elements of the machine's are the halves of a hash
//! ([`statement`]) of what the proof that was checked is of, which is
//! the root of the programs that it was checked against and the
//! public values of its tables. The hash table makes that hash, of
//! the values that the check itself took in, and the machine finds it
//! to be its public values. So a proof of the tables says "a proof of
//! that, for those programs, was checked", to whoever works the hash
//! out and holds the proof to it.

use crate::alg::{self, Alg, Field, Script};
use crate::argument::{self, Proof, Stated};
use crate::circuit::{Circuit, Table};
use crate::commit::{JOINER, Leaves, Opening, Opens, Params, Shown};
use crate::field::F;
use crate::hash::{Digest, Domain, hash_in};
use crate::hashes::{self, Opened, Sent, Trace};
use crate::machine::{self, Assembly, Layout, NOTHING, OUTSIDE, OWN, Op, Ref};
use crate::merkle;
use crate::transcript::STEP;
use std::collections::BTreeMap;

/// A value of the arithmetic that makes tables: a constant, or what a
/// row of the machine gives or is sent. With each is the element that
/// it is, for the proof in hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sym {
	Const(F),
	Made(Ref, F),
}

impl Sym {
	/// The element that it is.
	pub fn value(&self) -> F {
		match self {
			Sym::Const(value) | Sym::Made(_, value) => *value,
		}
	}
}

/// A root, as the tables have one: its two halves as values, and the
/// hash itself.
#[derive(Clone, Debug)]
pub struct Rooted {
	halves: [Sym; 2],
	digest: Digest,
}

impl Rooted {
	/// A root that is fixed for the tables: part of their programs.
	pub fn fixed(digest: &Digest) -> Self {
		let halves = halves(digest).map(Sym::Const);
		Self {
			halves,
			digest: *digest,
		}
	}

	/// A root that the machine has as two values, `halves`, which are
	/// the halves of `digest`.
	pub fn held(halves: [Sym; 2], digest: Digest) -> Self {
		Self { halves, digest }
	}

	/// The two halves, as values.
	pub fn halves(&self) -> [Sym; 2] {
		self.halves
	}

	/// The hash itself.
	pub fn digest(&self) -> Digest {
		self.digest
	}
}

/// A place that the transcript chose, as the tables have one: which
/// query it is, the address that the hash table sends it at, and the
/// place itself.
#[derive(Clone, Debug)]
pub struct Picked {
	number: usize,
	address: u32,
	value: u32,
}

/// The two halves of `digest`, as elements.
pub fn halves(digest: &Digest) -> [F; 2] {
	let half = |at: usize| {
		let mut bytes = [0; F::BYTES];
		bytes.copy_from_slice(&digest[at..at + F::BYTES]);
		F::from_bytes(&bytes)
	};
	[half(0), half(F::BYTES)]
}

/// The words of `element`, the lowest first.
fn words(element: F) -> [u32; 4] {
	std::array::from_fn(|i| (element.0 >> (32 * i)) as u32)
}

/// What the hash table is to do, in the order that it does it. It is
/// kept as this until all of the check has run, as what a row sends is
/// not all known when the row is come to.
enum Event {
	Step {
		domain: Domain,
		fresh: Option<Digest>,
		data: Vec<u8>,
		sent: Sent,
	},
	Opening {
		entries: Vec<u32>,
		index: u32,
		siblings: Vec<Digest>,
		opened: Opened,
	},
}

/// The arithmetic that makes tables, and all that the transcript and
/// the leaves keep with it.
pub struct Compiler {
	assembly: Assembly,
	/// The rows whose result is to be nothing.
	asserted: Vec<usize>,
	events: Vec<Event>,
	/// What the hash table sends the machine: each value by its
	/// address.
	outside: BTreeMap<u32, F>,
	/// How many addresses have been given out, of those that the hash
	/// table sends the machine at and of those that it uses within
	/// itself.
	sent: u32,
	within: u32,
	/// The transcript's state, and whether it has taken a step.
	state: Digest,
	begun: bool,
	/// How many places the transcript has chosen.
	picked: usize,
	/// For each query, where the rows of its leaf in the first tree
	/// are among the events: and for each query and each number of
	/// bits cut off its place, those of the tree whose leaves are at
	/// that.
	first: BTreeMap<usize, usize>,
	at_shift: BTreeMap<(usize, usize), usize>,
	/// The places that the machine has been shown, each once.
	shown: BTreeMap<(usize, usize), Sym>,
}

impl Compiler {
	/// An arithmetic for the check of a proof whose transcript begins
	/// from the state `state`.
	pub fn new(state: Digest) -> Self {
		Self {
			assembly: Assembly::new(),
			asserted: Vec::new(),
			events: Vec::new(),
			outside: BTreeMap::new(),
			sent: 0,
			within: 0,
			state,
			begun: false,
			picked: 0,
			first: BTreeMap::new(),
			at_shift: BTreeMap::new(),
			shown: BTreeMap::new(),
		}
	}

	/// Begins another check: its transcript is from the state `state`,
	/// and has nothing of the one before.
	pub fn begin(&mut self, state: Digest) {
		self.state = state;
		self.begun = false;
	}

	/// Runs the check of a proof, so that it leaves rows: of a proof
	/// made with `template` of the tables `stated`, against the
	/// programs whose root is `programs`, on the transcript that was
	/// last begun. What is given is each table's public values, a
	/// value to a word, as the check took them in.
	///
	/// With `proof`, the rows are of that proof. There is nothing if it
	/// is seen not to be one as the check runs: one that is not, and is
	/// not seen not to be, leaves rows that do not hold. With no proof,
	/// the rows are of nothing, and are wanted for their programs.
	pub fn check(
		&mut self,
		template: &Params,
		stated: &[Stated],
		programs: Option<&Rooted>,
		proof: Option<&Proof>,
	) -> Option<Vec<Vec<Sym>>> {
		let shaped;
		let (proof, mut leaves) = match proof {
			Some(proof) => (proof, Leafed(Some(&proof.opening))),
			None => {
				shaped = Proof::shaped(template, stated);
				(&shaped, Leafed(None))
			}
		};
		let script = &mut Scripted;
		argument::check_with(self, script, &mut leaves, template, stated, programs, proof)
	}

	/// A value that the hash table sends the machine: its address, and
	/// the value as the machine has it.
	fn send(&mut self, value: F) -> (u32, Sym) {
		self.sent += 1;
		let address = OUTSIDE + self.sent;
		self.outside.insert(address, value);
		(address, Sym::Made(Ref::Outside(address), value))
	}

	/// An address for what one row of the hash table sends another.
	fn pass(&mut self) -> u32 {
		self.within += 1;
		assert!(
			self.within < NOTHING - OWN,
			"more places than there are addresses"
		);
		OWN + self.within
	}

	/// A row of the machine: what it gives.
	fn row(&mut self, op: Op, value: F) -> Sym {
		Sym::Made(self.assembly.push(op), value)
	}

	/// A value as a row reads it: what it is the result of, or the
	/// constant that it is.
	fn read(value: &Sym) -> (Ref, F) {
		match value {
			Sym::Const(constant) => (Ref::None, *constant),
			Sym::Made(made, _) => (*made, F::ZERO),
		}
	}

	/// A step of the transcript, in `domain`, taking in `data`: the
	/// state that it leaves is given.
	fn step(&mut self, domain: Domain, data: Vec<u8>, mut sent: Sent) -> Digest {
		// The first step begins from a state that no row left: the hash
		// table sends it, and the machine finds it to be the state that
		// the programs hold.
		let fresh = (!self.begun).then_some(self.state);
		if let Some(state) = fresh {
			for (half, address) in halves(&state).into_iter().zip(&mut sent.state) {
				let (at, value) = self.send(half);
				*address = at;
				self.same(&value, &Sym::Const(half));
			}
			self.begun = true;
		}
		self.state = hash_in(domain, &[&self.state, &data]);
		self.events.push(Event::Step {
			domain,
			fresh,
			data,
			sent,
		});
		self.state
	}

	/// Takes `bytes` into the transcript, as elements that are sent to
	/// the machine: the values of them.
	fn absorb(&mut self, bytes: &[u8]) -> Vec<Sym> {
		let mut values = Vec::with_capacity(bytes.len() / F::BYTES);
		let mut left = bytes;
		loop {
			let (domain, part) = match left.len() > STEP {
				true => (Domain::AbsorbMore, &left[..STEP]),
				false => (Domain::Absorb, left),
			};
			let mut sent = Sent::default();
			for element in part.chunks_exact(F::BYTES) {
				let mut whole = [0; F::BYTES];
				whole.copy_from_slice(element);
				let (address, value) = self.send(F::from_bytes(&whole));
				sent.data.push(address);
				values.push(value);
			}
			self.step(domain, part.to_vec(), sent);
			left = &left[part.len()..];
			if domain == Domain::Absorb {
				return values;
			}
		}
	}

	/// The hash of the elements `data`, as a statement is hashed
	/// ([`hash_of`]): the hash table makes it. What is given is the
	/// elements as the hash table sends them to the machine, and the
	/// hash.
	///
	/// The elements are whatever whoever makes the rows gives: it is
	/// how a value comes to the machine that no check made. What they
	/// are to be, if anything, is for the machine to find
	/// ([`Alg::same`]).
	pub fn hash(&mut self, data: &[F]) -> (Vec<Sym>, Rooted) {
		assert!(
			data.len() * F::BYTES <= STEP,
			"more than is hashed in one step"
		);
		// The hash begins from a state of nothing, which the machine
		// finds to be that.
		let mut sent = Sent::default();
		for address in &mut sent.state {
			let (at, value) = self.send(F::ZERO);
			*address = at;
			self.same(&value, &Sym::Const(F::ZERO));
		}
		let mut values = Vec::with_capacity(data.len());
		for element in data {
			let (address, value) = self.send(*element);
			sent.data.push(address);
			values.push(value);
		}
		let digest = hash_of(data);
		let mut out = [Sym::Const(F::ZERO); 2];
		let all = halves(&digest).into_iter().zip(&mut sent.out).zip(&mut out);
		for ((half, address), value) in all {
			(*address, *value) = self.send(half);
		}
		self.events.push(Event::Step {
			domain: Domain::Statement,
			fresh: Some([0; 32]),
			data: data.iter().flat_map(|e| e.to_bytes()).collect(),
			sent,
		});
		let hash = Rooted {
			halves: out,
			digest,
		};
		(values, hash)
	}

	/// Has the tables state the hash `hash`: the machine finds it to be
	/// its public elements. The hash is given.
	pub fn state(&mut self, hash: &Rooted) -> Digest {
		for (which, half) in hash.halves.iter().enumerate() {
			let public = Sym::Made(Ref::Public(which), half.value());
			self.same(half, &public);
		}
		hash.digest
	}

	/// Finds the hash `name` to be a leaf of the tree whose root is
	/// `root`: at the place `place`, with the hashes `siblings` beside
	/// the way up from it, the lowest first. The hash table climbs the
	/// way, from a place that nothing says, and the machine finds the
	/// top to be the root. What is given is the name as the machine has
	/// it.
	///
	/// A name that is not in the tree leaves rows that do not hold.
	pub fn member(
		&mut self,
		name: &Digest,
		place: u32,
		siblings: &[Digest],
		root: &Rooted,
	) -> Rooted {
		let mut opened = Opened {
			anywhere: true,
			..Opened::default()
		};
		let mut entries = [Sym::Const(F::ZERO); 2];
		for (half, entry) in halves(name).into_iter().zip(&mut entries) {
			let (address, value) = self.send(half);
			opened.entries.push(address);
			*entry = value;
		}
		let mut top = merkle::leaf(&halves(name));
		for (level, sibling) in siblings.iter().enumerate() {
			top = match place >> level & 1 {
				0 => merkle::node(&top, sibling),
				_ => merkle::node(sibling, &top),
			};
		}
		let all = halves(&top)
			.into_iter()
			.zip(&mut opened.root)
			.zip(&root.halves);
		for ((half, address), held) in all {
			let (at, value) = self.send(half);
			*address = at;
			self.same(&value, held);
		}
		self.events.push(Event::Opening {
			entries: halves(name).into_iter().flat_map(words).collect(),
			index: place,
			siblings: siblings.to_vec(),
			opened,
		});
		Rooted {
			halves: entries,
			digest: *name,
		}
	}

	/// The tables that the check has come to, when what they state is
	/// the hash `stated`.
	pub fn finish(self, stated: Digest) -> Compiled {
		self.finish_sized(stated, 0, 0)
	}

	/// The same, with tables of `2^machine` and `2^hashes` rows at the
	/// least.
	pub fn finish_sized(self, stated: Digest, machine: usize, hashes: usize) -> Compiled {
		// What nothing needs of the machine is left out: and of what
		// the hash table could send it, only what it reads is sent.
		let assembly = self.assembly.pruned(&self.asserted);
		let read = assembly.outside();
		let kept = |address: &mut u32| {
			if read.binary_search(address).is_err() {
				*address = 0;
			}
		};
		let mut trace = Trace::new();
		for event in self.events {
			match event {
				Event::Step {
					domain,
					fresh,
					data,
					mut sent,
				} => {
					let all = sent
						.state
						.iter_mut()
						.chain(&mut sent.data)
						.chain(&mut sent.out);
					all.for_each(kept);
					trace.step(domain, fresh.as_ref(), &data, &sent);
				}
				Event::Opening {
					entries,
					index,
					siblings,
					mut opened,
				} => {
					opened
						.entries
						.iter_mut()
						.chain(&mut opened.root)
						.for_each(kept);
					opened
						.shows
						.retain(|(_, address)| read.binary_search(address).is_ok());
					trace.opening(&entries, index, &siblings, &opened);
				}
			}
		}
		let mut layout = assembly.layout();
		layout.at_least(machine);
		trace.at_least(hashes);
		Compiled {
			operations: assembly.len(),
			layout,
			outside: self.outside,
			trace,
			stated,
		}
	}
}

impl Alg for Compiler {
	type V = Sym;

	fn constant(&mut self, value: F) -> Sym {
		Sym::Const(value)
	}

	fn add(&mut self, a: &Sym, b: &Sym) -> Sym {
		let value = a.value() + b.value();
		match (a, b) {
			(Sym::Const(_), Sym::Const(_)) => Sym::Const(value),
			(made, Sym::Const(constant)) | (Sym::Const(constant), made) if *constant == F::ZERO => {
				*made
			}
			(Sym::Made(made, _), Sym::Const(k)) | (Sym::Const(k), Sym::Made(made, _)) => {
				let op = Op {
					a: *made,
					k: *k,
					one: true,
					..Op::default()
				};
				self.row(op, value)
			}
			(Sym::Made(a, _), Sym::Made(d, _)) => {
				let op = Op {
					a: *a,
					d: *d,
					one: true,
					..Op::default()
				};
				self.row(op, value)
			}
		}
	}

	fn mul(&mut self, a: &Sym, b: &Sym) -> Sym {
		let value = a.value() * b.value();
		match (a, b) {
			(Sym::Const(_), Sym::Const(_)) => Sym::Const(value),
			(_, Sym::Const(k)) | (Sym::Const(k), _) if *k == F::ZERO => Sym::Const(F::ZERO),
			(made, Sym::Const(k)) | (Sym::Const(k), made) if *k == F::ONE => *made,
			(Sym::Made(made, _), Sym::Const(k)) | (Sym::Const(k), Sym::Made(made, _)) => {
				let op = Op {
					k: *k,
					b: *made,
					..Op::default()
				};
				self.row(op, value)
			}
			(Sym::Made(a, _), Sym::Made(b, _)) => {
				let op = Op {
					a: *a,
					b: *b,
					..Op::default()
				};
				self.row(op, value)
			}
		}
	}

	fn same(&mut self, a: &Sym, b: &Sym) -> Option<()> {
		// A row that adds the two, whose result nothing reads: so it is
		// nothing, or the rows do not hold. Two constants are the same
		// or not for every proof, and are not for a row to say.
		if let (Sym::Const(a), Sym::Const(b)) = (a, b) {
			return (a == b).then_some(());
		}
		let ((a, k), (d, more)) = (Self::read(a), Self::read(b));
		let op = Op {
			a,
			d,
			k: k + more,
			one: true,
			..Op::default()
		};
		self.assembly.push(op);
		self.asserted.push(self.assembly.len() - 1);
		Some(())
	}

	fn bits(&mut self, _: &Sym) -> Option<Vec<Sym>> {
		None
	}

	fn fused(&mut self, a: &Sym, d: &Sym, k: F, b: &Sym, c: &Sym) -> Sym {
		// A row, where what is multiplied by is a result and what is
		// added is one or nothing: constants in the sum are the row's
		// own. Otherwise it is sums and products, as they come.
		let added = match c {
			Sym::Made(made, _) => Some(*made),
			Sym::Const(constant) if *constant == F::ZERO => Some(Ref::None),
			Sym::Const(_) => None,
		};
		// What is multiplied by: a result, or one, which a row has.
		let by = match b {
			Sym::Made(made, _) => Some((*made, false)),
			Sym::Const(constant) if *constant == F::ONE => Some((Ref::None, true)),
			Sym::Const(_) => None,
		};
		if let (Some((by, one)), Some(added)) = (by, added) {
			let value = (a.value() + d.value() + k) * b.value() + c.value();
			let ((first, more), (second, most)) = (Self::read(a), Self::read(d));
			let (first, second) = match first {
				Ref::None => (second, first),
				_ => (first, second),
			};
			// With no result in it at all, it is a constant.
			if (first, by, added) == (Ref::None, Ref::None, Ref::None) {
				return Sym::Const(value);
			}
			let op = Op {
				a: first,
				d: second,
				k: k + more + most,
				b: by,
				one,
				c: added,
			};
			return self.row(op, value);
		}
		let sum = self.add(a, d);
		let sum = self.add(&sum, &Sym::Const(k));
		self.add_mul(c, &sum, b)
	}

	fn add_mul(&mut self, a: &Sym, b: &Sym, c: &Sym) -> Sym {
		// One row, where a row can be all of it: a product of two
		// results, or of a result by a constant, with a result added.
		let value = a.value() + b.value() * c.value();
		let added = match a {
			Sym::Made(made, _) => Some(*made),
			Sym::Const(constant) if *constant == F::ZERO => Some(Ref::None),
			Sym::Const(_) => None,
		};
		let op = match (added, b, c) {
			(Some(added), Sym::Made(a, _), Sym::Made(b, _)) => Op {
				a: *a,
				b: *b,
				c: added,
				..Op::default()
			},
			(Some(added), Sym::Made(made, _), Sym::Const(k))
			| (Some(added), Sym::Const(k), Sym::Made(made, _))
				if *k != F::ZERO =>
			{
				Op {
					k: *k,
					b: *made,
					c: added,
					..Op::default()
				}
			}
			_ => {
				let product = self.mul(b, c);
				return self.add(a, &product);
			}
		};
		self.row(op, value)
	}
}

/// The transcript that makes rows of the hash table. All that it keeps
/// is with the arithmetic.
pub struct Scripted;

impl Script<Compiler> for Scripted {
	type Root = Rooted;
	type Index = Picked;

	fn absorb(&mut self, alg: &mut Compiler, bytes: &[u8]) {
		// What is fixed for the kind of proof is not hashed by any row:
		// the state that it leaves is where the rows begin from, and is
		// the programs'.
		assert!(!alg.begun, "sizes that are taken in after something else");
		let mut left = bytes;
		while left.len() > STEP {
			alg.state = hash_in(Domain::AbsorbMore, &[&alg.state, &left[..STEP]]);
			left = &left[STEP..];
		}
		alg.state = hash_in(Domain::Absorb, &[&alg.state, left]);
	}

	fn absorb_root(&mut self, alg: &mut Compiler, root: &Rooted) {
		let taken = alg.absorb(&root.digest);
		for (taken, half) in taken.iter().zip(&root.halves) {
			alg.same(taken, half);
		}
	}

	fn root(&mut self, alg: &mut Compiler, sent: &Digest) -> Rooted {
		let taken = alg.absorb(sent);
		Rooted {
			halves: [taken[0], taken[1]],
			digest: *sent,
		}
	}

	fn absorb_elements(&mut self, alg: &mut Compiler, sent: &[F]) -> Vec<Sym> {
		let bytes: Vec<u8> = sent.iter().flat_map(|e| e.to_bytes()).collect();
		alg.absorb(&bytes)
	}

	fn challenge(&mut self, alg: &mut Compiler) -> Sym {
		let state = hash_in(Domain::Challenge, &[&alg.state]);
		let (address, value) = alg.send(halves(&state)[0]);
		let sent = Sent {
			out: [address, 0],
			..Sent::default()
		};
		alg.step(Domain::Challenge, Vec::new(), sent);
		value
	}

	fn ground(
		&mut self,
		alg: &mut Compiler,
		bits: u32,
		nonce: impl FnOnce() -> Option<u64>,
	) -> Option<Sym> {
		if bits == 0 {
			return Some(self.challenge(alg));
		}
		// The number is taken as it is sent: whether it does the work
		// is for the row to say, which does not hold if it does not.
		let nonce = nonce().unwrap_or(0).to_le_bytes();
		let state = hash_in(Domain::Ground, &[&alg.state, &nonce]);
		let (address, value) = alg.send(halves(&state)[0]);
		let sent = Sent {
			out: [address, 0],
			grind: bits,
			..Sent::default()
		};
		alg.step(Domain::Ground, nonce.to_vec(), sent);
		Some(value)
	}

	fn index(&mut self, alg: &mut Compiler, bits: u32) -> Picked {
		let address = alg.pass();
		let sent = Sent {
			pick: (bits, address),
			..Sent::default()
		};
		let state = alg.step(Domain::Challenge, Vec::new(), sent);
		let low = u32::from_le_bytes([state[0], state[1], state[2], state[3]]);
		alg.picked += 1;
		Picked {
			number: alg.picked - 1,
			address,
			value: low & 1u32.checked_shl(bits).map_or(!0, |bit| bit - 1),
		}
	}
}

/// What shows the leaves by rows of the hash table: from the opening
/// as it was sent, or from none, where it is the programs alone that
/// are wanted and every leaf is of nothing.
pub struct Leafed<'a>(pub Option<&'a Opening>);

impl Opens<Compiler, Scripted> for Leafed<'_> {
	fn leaves(
		&mut self,
		alg: &mut Compiler,
		tree: &Leaves<Rooted>,
		queries: &[Picked],
		made: Option<&[Sym]>,
	) -> Option<Vec<Vec<Sym>>> {
		// The leaves as they are, and each one's own way up: from what
		// was sent, which shows them together. With nothing sent, each
		// is a leaf of nothing, with nothing beside its way.
		let (entries, shown, ways) = match self.0 {
			Some(opening) => {
				let places: Vec<u64> = queries.iter().map(|query| u64::from(query.value)).collect();
				let values: Option<Vec<F>> = made.map(|made| made.iter().map(Sym::value).collect());
				let native = Leaves {
					tree: tree.tree,
					root: &tree.root.digest,
					height: tree.height,
					leaf: tree.leaf,
					shift: tree.shift,
				};
				let entries =
					Shown(opening).leaves(&mut Field, &native, &places, values.as_deref())?;
				let mut shown: Vec<(usize, Digest)> = Vec::with_capacity(queries.len());
				for (place, entries) in places.iter().zip(&entries) {
					shown.push(((*place >> tree.shift) as usize, merkle::leaf(entries)));
				}
				shown.sort_unstable_by_key(|(place, _)| *place);
				shown.dedup_by_key(|(place, _)| *place);
				let given = match tree.tree {
					JOINER => &opening.joined_path,
					at => opening.paths.get(at)?,
				};
				let ways = merkle::paths(tree.height, &shown, given)?;
				(entries, shown, ways)
			}
			None => {
				let entries = vec![vec![F::ZERO; 1 << tree.leaf]; queries.len()];
				let mut shown: Vec<(usize, Digest)> = Vec::with_capacity(queries.len());
				for query in queries {
					shown.push(((query.value >> tree.shift) as usize, [0; 32]));
				}
				shown.sort_unstable_by_key(|(place, _)| *place);
				shown.dedup_by_key(|(place, _)| *place);
				let ways = vec![vec![[0; 32]; tree.height]; shown.len()];
				(entries, shown, ways)
			}
		};

		let mut all = Vec::with_capacity(queries.len());
		for (at, (query, entries)) in queries.iter().zip(&entries).enumerate() {
			let place = query.value >> tree.shift;
			let way = shown
				.binary_search_by_key(&(place as usize), |(place, _)| *place)
				.ok()?;
			// Where the leaf's rows take their place from: the place
			// that was chosen, for the first tree; and for another,
			// what a row of the first tree's way up passes on, where
			// the place is cut down to this tree's. The tree that
			// joins takes it from the tree whose leaves are where its
			// own are.
			let mut opened = Opened::default();
			opened.take = match tree.tree {
				0 => query.address,
				other => {
					let address = alg.pass();
					let (from, bits) = match other {
						JOINER => (alg.at_shift[&(query.number, tree.shift)], 0),
						_ => (alg.first[&query.number], tree.shift),
					};
					if let Event::Opening { opened, .. } = &mut alg.events[from] {
						opened.passes.push((bits, address));
					}
					address
				}
			};
			let mut values = Vec::with_capacity(entries.len());
			for entry in entries {
				let (address, value) = alg.send(*entry);
				opened.entries.push(address);
				values.push(value);
			}
			// The root that the way comes to is the tree's.
			for (half, (address, root)) in halves(&tree.root.digest)
				.into_iter()
				.zip(opened.root.iter_mut().zip(&tree.root.halves))
			{
				let (at, value) = alg.send(half);
				*address = at;
				alg.same(&value, root);
			}
			if tree.tree == 0 {
				alg.first.insert(query.number, alg.events.len());
			}
			if tree.tree != JOINER {
				alg.at_shift
					.insert((query.number, tree.shift), alg.events.len());
			}
			alg.events.push(Event::Opening {
				entries: entries.iter().flat_map(|entry| words(*entry)).collect(),
				index: place,
				siblings: ways[way].clone(),
				opened,
			});
			// The entry that the leaf before was folded to is this
			// leaf's, at the place that the query's bits say: the bits
			// that were cut off to come from that leaf to this.
			if let Some(made) = made {
				let mut bits = Vec::with_capacity(tree.leaf);
				for bit in tree.shift - tree.leaf..tree.shift {
					let low = self.place(alg, query, bit);
					let high = self.place(alg, query, bit + 1);
					bits.push(alg.add_mul(&low, &Sym::Const(F(2)), &high));
				}
				let held = alg::evaluate(alg, &values, &bits);
				alg.same(&held, &made[at]);
			}
			all.push(values);
		}
		Some(all)
	}

	fn place(&mut self, alg: &mut Compiler, query: &Picked, shift: usize) -> Sym {
		if let Some(shown) = alg.shown.get(&(query.number, shift)) {
			return *shown;
		}
		// A row of the first tree's way up shows it: the row whose
		// place is the query's with so many bits cut off.
		let (address, value) = alg.send(F(u128::from(query.value >> shift)));
		let first = alg.first[&query.number];
		if let Event::Opening { opened, .. } = &mut alg.events[first] {
			opened.shows.push((shift, address));
		}
		alg.shown.insert((query.number, shift), value);
		value
	}
}

/// The two tables that a check came to.
pub struct Compiled {
	/// How many operations the machine does.
	operations: usize,
	layout: Layout,
	outside: BTreeMap<u32, F>,
	trace: Trace,
	stated: Digest,
}

/// The two tables' circuits, rows and programs, kept whole.
pub struct Tables {
	pub machine: (Circuit, Vec<u32>, Vec<u32>),
	pub hashes: (Circuit, Vec<u32>, Vec<u32>),
	/// The machine's public values: the hash of what was checked, as
	/// two elements.
	pub public: Vec<u32>,
}

impl Compiled {
	/// How many rows of the machine do something, and of the hash
	/// table.
	pub fn used(&self) -> (usize, usize) {
		(self.layout.used(), self.trace.len())
	}

	/// How many rows the two tables have, as powers of two.
	pub fn log_rows(&self) -> (usize, usize) {
		(self.layout.log_rows(), self.trace.log_rows())
	}

	/// How many operations the machine does: it has a row for each, and
	/// more only if there are more values from outside than those.
	pub fn operations(&self) -> usize {
		self.operations
	}

	/// What the tables state: the hash of what the proof that was
	/// checked is of ([`statement`]).
	pub fn stated(&self) -> Digest {
		self.stated
	}

	/// The programs of the machine and of the hash table.
	pub fn programs(&self) -> (Vec<u32>, Vec<u32>) {
		(self.layout.program(), self.trace.program())
	}

	/// The two tables.
	pub fn tables(&self) -> Tables {
		let hashing = hashes::circuit();
		let rows = self.trace.rows(&hashing);
		Tables {
			machine: (
				machine::circuit(),
				self.layout
					.rows(|address| self.outside[&address], halves(&self.stated)),
				self.layout.program(),
			),
			hashes: (hashing, rows, self.trace.program()),
			public: public(&self.stated),
		}
	}
}

impl Tables {
	/// The machine's table and the hash table's.
	pub fn both(&self) -> [Table<'_>; 2] {
		let machine = Table {
			circuit: &self.machine.0,
			words: &self.machine.1,
			program: &self.machine.2,
			public: &self.public,
		};
		let hashes = Table {
			circuit: &self.hashes.0,
			words: &self.hashes.1,
			program: &self.hashes.2,
			public: &[],
		};
		[machine, hashes]
	}
}

/// The public values of the machine's table, when the tables state the
/// hash `stated`: its two halves, as the words of two elements.
pub fn public(stated: &Digest) -> Vec<u32> {
	halves(stated).into_iter().flat_map(words).collect()
}

/// The hash of the elements `data`, as a statement is hashed: in a
/// domain of its own, from a state of nothing.
pub fn hash_of(data: &[F]) -> Digest {
	let bytes: Vec<u8> = data.iter().flat_map(|e| e.to_bytes()).collect();
	hash_in(Domain::Statement, &[&[0; 32], &bytes])
}

/// What the tables that check a proof state, as a hash: of the root of
/// the programs that the proof is checked against, if it has programs,
/// and of the public values of each of its tables, a word to an
/// element. Whoever takes a proof of such tables works this out, and
/// holds the proof to it ([`public`]).
pub fn statement(programs: Option<&Digest>, stated: &[Stated]) -> Digest {
	let mut data: Vec<F> = programs.map_or(Vec::new(), |root| halves(root).to_vec());
	for table in stated {
		data.extend(table.public.iter().map(|word| F(u128::from(*word))));
	}
	hash_of(&data)
}

/// Runs the check of a proof so that it leaves tables: of a proof made
/// with `template` of the tables `stated`, against the programs whose
/// root is `programs`, on a transcript that begins from `state`. The
/// tables state what the proof is of ([`statement`]).
///
/// With `proof`, the tables are of that proof. There is nothing if it
/// is seen not to be one as the check runs: one that is not, and is
/// not seen not to be, leaves rows that do not hold. With no proof,
/// the tables are of nothing, and are wanted for their programs, which
/// are those of every proof of this shape.
pub fn compile(
	template: &Params,
	stated: &[Stated],
	programs: Option<&Digest>,
	proof: Option<&Proof>,
	state: Digest,
) -> Option<Compiled> {
	let mut compiler = Compiler::new(state);
	let root = programs.map(Rooted::fixed);
	let public = compiler.check(template, stated, root.as_ref(), proof)?;
	// What the tables state: the programs' root, and each table's
	// public values, as the check had them.
	let mut values: Vec<Sym> = root.iter().flat_map(|root| root.halves).collect();
	values.extend(public.into_iter().flatten());
	let data: Vec<F> = values.iter().map(Sym::value).collect();
	let (taken, hash) = compiler.hash(&data);
	for (taken, value) in taken.iter().zip(&values) {
		compiler.same(taken, value);
	}
	let stated = compiler.state(&hash);
	Some(compiler.finish(stated))
}

#[cfg(test)]
mod test {
	use crate::alg::{Alg, Script};
	use crate::argument::{Proof, Stated, commit_programs, prove, verify};
	use crate::circuit::{Circuit, Concrete, Ctx, Expr, Source, Sum, Symbolic, Table, balanced};
	use crate::commit::Params;
	use crate::field::F;
	use crate::hash::Digest;
	use crate::machine::{self, Assembly, OUTSIDE, Op, Ref};
	use crate::merkle::Tree;
	use crate::random::Rng;
	use crate::recursion::{
		Compiled, Compiler, Rooted, Scripted, Sym, compile, halves, hash_of, public, statement,
	};
	use crate::testing::elements;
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

	/// A table that is kept whole.
	struct Whole {
		circuit: Circuit,
		words: Vec<u32>,
		program: Vec<u32>,
		public: Vec<u32>,
	}

	impl Whole {
		fn table(&self) -> Table<'_> {
			Table {
				circuit: &self.circuit,
				words: &self.words,
				program: &self.program,
				public: &self.public,
			}
		}
	}

	/// A table of `rows` rows, each two additions of words of no
	/// pattern: nothing but constraints.
	fn additions(rows: usize, seed: u8) -> Whole {
		fn row<C: Ctx>(c: &mut C) {
			let (a, b) = (c.free(), c.free());
			let sum = c.add(&a, &b);
			let turned = c.rotr(&sum, 3);
			c.add(&turned, &a);
		}
		let mut symbolic = Symbolic::new();
		row(&mut symbolic);
		let circuit = symbolic.finish(0, 0);
		let mut rng = Rng::from_seed(&[seed; 32]);
		let mut words = Vec::new();
		for _ in 0..rows {
			let free = [
				u32::from_le_bytes(rng.bytes()),
				u32::from_le_bytes(rng.bytes()),
			];
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			row(&mut concrete);
			words.extend(concrete.words);
		}
		Whole {
			circuit,
			words,
			program: Vec::new(),
			public: Vec::new(),
		}
	}

	/// A table of the machine, of a small computation on two values
	/// that another table sends it, and that table: so, tables with a
	/// program, multiplications and a bus.
	fn computed(seed: u8) -> [Whole; 2] {
		let values = elements(seed, 2);
		let (first, second) = (Ref::Outside(OUTSIDE + 7), Ref::Outside(OUTSIDE + 8));
		let mut assembly = Assembly::new();
		let product = assembly.push(Op {
			a: first,
			b: second,
			..Op::default()
		});
		let wanted = assembly.push(Op {
			k: values[0] * values[1],
			one: true,
			..Op::default()
		});
		assembly.push(Op {
			a: product,
			d: wanted,
			one: true,
			..Op::default()
		});
		let layout = assembly.layout();
		let value = |address: u32| values[(address - OUTSIDE - 7) as usize];
		let machine = Whole {
			circuit: machine::circuit(),
			words: layout.rows(value, [F::ZERO; 2]),
			program: layout.program(),
			public: vec![0; 8],
		};
		// The table that sends the two values: a number and an element
		// a row.
		let mut symbolic = Symbolic::new();
		let free: [Expr; 5] = std::array::from_fn(|_| symbolic.free());
		let at = symbolic.place(&free[0]);
		symbolic.send(vec![
			Sum::of(Source::Row, at + 4, 1),
			Sum::of(Source::Row, at, 4),
		]);
		let circuit = symbolic.finish(0, 0);
		let mut words = vec![0u32; 16];
		for (at, (row, value)) in words.chunks_exact_mut(8).zip(&values).enumerate() {
			for (i, word) in row[..4].iter_mut().enumerate() {
				*word = (value.0 >> (32 * i)) as u32;
			}
			row[4] = OUTSIDE + 7 + at as u32;
		}
		let feeder = Whole {
			circuit,
			words,
			program: Vec::new(),
			public: Vec::new(),
		};
		[machine, feeder]
	}

	/// A proof of `wholes`, what it is of, and the state that its
	/// transcript began from.
	fn proven(wholes: &[Whole]) -> (Proof, Option<Digest>, Digest) {
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let any = wholes.iter().any(|whole| !whole.program.is_empty());
		let programs = any.then(|| commit_programs(&small(), &tables));
		let mut transcript = Transcript::new(b"inner");
		let state = transcript.state();
		let proof = prove(&small(), &tables, programs.as_ref(), &mut transcript);
		let root = programs.map(|programs| programs.root());
		let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
		let mut checking = Transcript::new(b"inner");
		assert!(verify(
			&small(),
			&stated,
			root.as_ref(),
			&proof,
			&mut checking
		));
		(proof, root, state)
	}

	/// The check of `proof` for `wholes`, as tables.
	fn compiled(
		wholes: &[Whole],
		proof: &Proof,
		root: Option<&Digest>,
		state: Digest,
	) -> Option<Compiled> {
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
		compile(&small(), &stated, root, Some(proof), state)
	}

	/// Whether the tables satisfy their circuits, and what they send is
	/// what they receive.
	fn holds(compiled: &Compiled) -> bool {
		let tables = compiled.tables();
		let both = tables.both();
		both.iter().all(|table| table.broken().is_none()) && balanced(&both)
	}

	/// A value that is the result of a row, and is `value`.
	fn made(alg: &mut Compiler, value: F) -> Sym {
		let op = Op {
			k: value,
			one: true,
			..Op::default()
		};
		alg.row(op, value)
	}

	#[test]
	fn recursion_arithmetic() {
		// Each thing that the arithmetic does comes to what the field's
		// does, as rows or as a constant: and the rows hold.
		let alg = &mut Compiler::new([0; 32]);
		let [x, y, z] = [F(0x1234_5678), F(0xffff_0000_ffff), F(77)];
		let (a, b, c) = (made(alg, x), made(alg, y), made(alg, z));
		let (k, nothing, one) = (alg.constant(F(9)), alg.zero(), alg.one());
		let mut all = Vec::new();
		let mut held = |value: Sym, expected: F| {
			assert_eq!(value.value(), expected);
			all.push((value, expected));
		};
		// Sums.
		assert_eq!(alg.add(&k, &one), Sym::Const(F(9) + F::ONE));
		assert_eq!(alg.add(&a, &nothing), a);
		assert_eq!(alg.add(&nothing, &a), a);
		let sum = alg.add(&a, &k);
		held(sum, x + F(9));
		let sum = alg.add(&k, &a);
		held(sum, x + F(9));
		let sum = alg.add(&a, &b);
		held(sum, x + y);
		// Products.
		assert_eq!(alg.mul(&k, &k), Sym::Const(F(9) * F(9)));
		assert_eq!(alg.mul(&a, &nothing), Sym::Const(F::ZERO));
		assert_eq!(alg.mul(&nothing, &a), Sym::Const(F::ZERO));
		assert_eq!(alg.mul(&a, &one), a);
		assert_eq!(alg.mul(&one, &a), a);
		let product = alg.mul(&a, &k);
		held(product, x * F(9));
		let product = alg.mul(&k, &a);
		held(product, x * F(9));
		let product = alg.mul(&a, &b);
		held(product, x * y);
		let product = alg.square(&b);
		held(product, y * y);
		let product = alg.scale(&c, F(3));
		held(product, z * F(3));
		// A product with something added: in one row, where it can be.
		let before = alg.assembly.len();
		let both = alg.add_mul(&c, &a, &b);
		held(both, z + x * y);
		let both = alg.add_mul(&c, &a, &k);
		held(both, z + x * F(9));
		let both = alg.add_mul(&c, &k, &a);
		held(both, z + x * F(9));
		let both = alg.add_mul(&nothing, &a, &b);
		held(both, x * y);
		assert_eq!(alg.assembly.len(), before + 4);
		// And in two, or none, where it cannot.
		let both = alg.add_mul(&k, &a, &b);
		held(both, F(9) + x * y);
		assert_eq!(alg.add_mul(&c, &a, &nothing), c);
		assert_eq!(alg.add_mul(&k, &k, &k), Sym::Const(F(9) + F(9) * F(9)));
		let both = alg.add_mul(&c, &k, &k);
		held(both, z + F(9) * F(9));
		assert_eq!(alg.assembly.len(), before + 4 + 2 + 1);
		// All that a row does, in one: and where it cannot be one,
		// still what it is.
		let before = alg.assembly.len();
		let whole = alg.fused(&a, &b, F(5), &c, &a);
		held(whole, (x + y + F(5)) * z + x);
		let whole = alg.fused(&a, &k, F(5), &c, &nothing);
		held(whole, (x + F(9) + F(5)) * z);
		let whole = alg.fused(&nothing, &a, F::ZERO, &c, &b);
		held(whole, x * z + y);
		let whole = alg.fused(&k, &one, F(5), &c, &b);
		held(whole, (F(9) + F::ONE + F(5)) * z + y);
		let whole = alg.fused(&a, &a, F(5), &c, &nothing);
		held(whole, F(5) * z);
		// Multiplied by one, it is three added: and of constants, a
		// constant.
		let whole = alg.fused(&a, &b, F::ZERO, &one, &c);
		held(whole, x + y + z);
		assert_eq!(alg.assembly.len(), before + 6);
		assert_eq!(
			alg.fused(&k, &one, F(5), &one, &nothing),
			Sym::Const(F(9) + F::ONE + F(5))
		);
		let whole = alg.fused(&a, &b, F(5), &k, &c);
		held(whole, (x + y + F(5)) * F(9) + z);
		let whole = alg.fused(&a, &b, F(5), &c, &k);
		held(whole, (x + y + F(5)) * z + F(9));
		// Constants are the same or not for every proof.
		assert_eq!(alg.same(&k, &k), Some(()));
		assert_eq!(alg.same(&k, &one), None);
		assert!(alg.bits(&a).is_none());

		// Each result is found to be what it should: and the rows hold.
		for (value, expected) in &all {
			assert_eq!(alg.same(value, &Sym::Const(*expected)), Some(()));
		}
		assert_eq!(alg.same(&a, &a), Some(()));
		let tables = std::mem::replace(alg, Compiler::new([0; 32]))
			.finish([0; 32])
			.tables();
		let machine = tables.both()[0];
		assert!(machine.broken().is_none() && balanced(&[machine]));

		// One that is found to be what it is not: the rows do not.
		let alg = &mut Compiler::new([0; 32]);
		let a = made(alg, x);
		assert_eq!(alg.same(&a, &Sym::Const(x + F::ONE)), Some(()));
		let tables = std::mem::replace(alg, Compiler::new([0; 32]))
			.finish([0; 32])
			.tables();
		assert!(!balanced(&[tables.both()[0]]));
	}

	#[test]
	fn recursion_transcript() {
		// The transcript, as rows: every value that it gives is the
		// transcript's own, and the two tables hold.
		let begin = Transcript::new(b"steps");
		let root = [0x3c; 32];
		let sent = elements(8, 70);
		let run = |nonce: Option<u64>| {
			let mut native = begin.clone();
			let alg = &mut Compiler::new(begin.state());
			let script = &mut Scripted;
			// What is fixed, at the start; then elements, more than one
			// step holds; a root that is sent, and one that is fixed.
			native.absorb(&[7; 1000]);
			Script::absorb(script, alg, &[7; 1000]);
			native.absorb_elements(&sent);
			let taken = script.absorb_elements(alg, &sent);
			let values: Vec<F> = taken.iter().map(Sym::value).collect();
			assert_eq!(values, sent);
			native.absorb(&root);
			let rooted = script.root(alg, &root);
			native.absorb(&root);
			script.absorb_root(alg, &rooted);
			native.absorb(&[0x11; 32]);
			script.absorb_root(alg, &Rooted::fixed(&[0x11; 32]));
			// Challenges: one that is had for nothing, one that is
			// worked for, and a place.
			let challenge = script.challenge(alg);
			assert_eq!(challenge.value(), native.challenge());
			let (found, worked) = native.clone().grind(6);
			let number = nonce.unwrap_or(found);
			let ground = script.ground(alg, 6, || Some(number)).unwrap();
			if nonce.is_none() {
				native.ground(6, found);
				assert_eq!(ground.value(), worked);
				let free = script.ground(alg, 0, || None).unwrap();
				assert_eq!(free.value(), native.challenge());
				let picked = script.index(alg, 11);
				assert_eq!(u64::from(picked.value), native.index(11));
				assert_eq!((picked.number, alg.picked), (0, 1));
				assert_eq!(alg.state, native.state());
			}
			// What the machine reads of it, it is sent: all the
			// elements, and the challenges.
			let read: Vec<Sym> = taken.iter().chain(&[challenge, ground]).copied().collect();
			for value in &read {
				let expected = Sym::Const(value.value());
				alg.same(value, &expected);
			}
			std::mem::replace(alg, Compiler::new([0; 32])).finish([0; 32])
		};
		let checked = run(None);
		// A place that nothing takes is on the bus with nowhere to go:
		// all else is as it should be.
		let tables = checked.tables();
		assert!(tables.both().iter().all(|table| table.broken().is_none()));
		assert!(!balanced(&tables.both()));
		// And a number that does not do the work leaves rows that do
		// not hold.
		let native = {
			let mut native = begin.clone();
			native.absorb(&[7; 1000]);
			native.absorb_elements(&sent);
			native.absorb(&root);
			native.absorb(&root);
			native.absorb(&[0x11; 32]);
			native.challenge();
			native
		};
		let wrong = (0..)
			.find(|n| native.clone().ground(6, *n).is_none())
			.unwrap();
		let tables = run(Some(wrong)).tables();
		assert!(tables.both()[1].broken().is_some());
	}

	#[test]
	#[should_panic(expected = "sizes that are taken in after something else")]
	fn recursion_sizes_late() {
		let alg = &mut Compiler::new([0; 32]);
		Scripted.challenge(alg);
		Script::absorb(&mut Scripted, alg, &[1]);
	}

	#[test]
	fn recursion_checks() {
		// A proof is checked by tables: of a table of nothing but
		// constraints, and of tables with all else that there is.
		let plain = [additions(4, 1)];
		let (proof, root, state) = proven(&plain);
		let checked = compiled(&plain, &proof, root.as_ref(), state).unwrap();
		assert!(holds(&checked));
		let (machine, hashes) = checked.used();
		assert!(machine > 100 && hashes > 20, "{} and {}", machine, hashes);

		let all = computed(1);
		let (proof, root, state) = proven(&all);
		let checked = compiled(&all, &proof, root.as_ref(), state).unwrap();
		assert!(holds(&checked));
	}

	/// What `wholes` are said to be, for a check.
	fn stated_of<'a>(tables: &'a [Table<'a>]) -> Vec<Stated<'a>> {
		tables.iter().map(Stated::of).collect()
	}

	#[test]
	fn recursion_from_shape() {
		// The programs of the tables that check a proof are made from
		// the proof's shape, with no proof: and are those that a proof
		// makes.
		for wholes in [vec![additions(4, 7)], computed(7).into_iter().collect()] {
			let (proof, root, state) = proven(&wholes);
			let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
			let stated = stated_of(&tables);
			let from_proof =
				compile(&small(), &stated, root.as_ref(), Some(&proof), state).unwrap();
			let from_shape = compile(&small(), &stated, root.as_ref(), None, state).unwrap();
			assert_eq!(from_shape.programs(), from_proof.programs());
			assert_eq!(from_shape.used(), from_proof.used());
			assert_eq!(from_shape.operations(), from_proof.operations());
			// The tables of no proof are of nothing: they do not hold.
			assert!(!holds(&from_shape));
		}
	}

	#[test]
	#[ignore = "slow: the tables that check a proof of the size that a chain's is"]
	fn recursion_full_size() {
		// What it takes to check one proof of the two tables at the
		// sizes that the tables that check a proof come to, at the
		// level of the main network: counted with no proof made.
		let template = Params::proven(0, 2, 124);
		let (machine, hashes) = (machine::circuit(), crate::hashes::circuit());
		let public = [0u32; 8];
		for (machine_rows, hash_rows) in [(18, 15), (19, 16)] {
			let stated = [
				Stated {
					circuit: &machine,
					rows: machine_rows,
					public: &public,
				},
				Stated {
					circuit: &hashes,
					rows: hash_rows,
					public: &[],
				},
			];
			let checked = compile(&template, &stated, Some(&[0; 32]), None, [0; 32]).unwrap();
			let used = checked.used();
			let operations = checked.operations();
			println!(
				"2^{machine_rows} and 2^{hash_rows} rows: {} of the machine ({operations} operations), {} of hashing",
				used.0, used.1
			);
			assert_eq!(
				used,
				FULL[machine_rows - 18],
				"what a check takes has changed"
			);
		}
	}

	/// How many rows of the machine and of the hash table the check of
	/// one proof takes, at the main network's level: of a proof of a
	/// machine of `2^18` rows with a hash table of `2^15`, and of one
	/// of twice each.
	const FULL: [(usize, usize); 2] = [(184_600, 16_800), (191_526, 17_835)];

	#[test]
	fn recursion_states() {
		// What the tables state is the hash of what was checked: of the
		// programs' root and the public values. The machine's public
		// values are that, and nothing else.
		let wholes = computed(9);
		let (proof, root, state) = proven(&wholes);
		let checked = compiled(&wholes, &proof, root.as_ref(), state).unwrap();
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let stated = stated_of(&tables);
		assert_eq!(checked.stated(), statement(root.as_ref(), &stated));
		let made = checked.tables();
		assert_eq!(made.public, public(&checked.stated()));
		assert!(made.both()[0].broken().is_none());
		for word in [0, 3, 4, 7] {
			let mut other = checked.tables();
			other.public[word] ^= 1;
			assert!(!balanced(&other.both()), "word {}", word);
		}
		// Another root, or other public values, is another hash.
		assert_ne!(statement(None, &stated), checked.stated());
		let mut other = stated.clone();
		let more = [1u32; 8];
		other[0].public = &more;
		assert_ne!(statement(root.as_ref(), &other), checked.stated());
	}

	#[test]
	#[should_panic(expected = "more than is hashed in one step")]
	fn recursion_hashes_much() {
		let alg = &mut Compiler::new([0; 32]);
		alg.hash(&[F::ONE; 63]);
	}

	#[test]
	fn recursion_hash() {
		// A hash of what whoever makes the rows gives: the machine has
		// the elements and the hash, and can hold either to anything.
		let data = elements(60, 5);
		let made = |data: &[F], held: F| {
			let alg = &mut Compiler::new([0; 32]);
			let (taken, hash) = alg.hash(data);
			assert_eq!(hash.digest(), hash_of(data));
			let both = hash.halves().map(|half| half.value());
			assert_eq!(both, halves(&hash_of(data)));
			let values: Vec<F> = taken.iter().map(Sym::value).collect();
			assert_eq!(values, *data);
			alg.same(&taken[3], &Sym::Const(held)).unwrap();
			let digest = alg.state(&hash);
			std::mem::replace(alg, Compiler::new([0; 32])).finish(digest)
		};
		let good = made(&data, data[3]);
		assert!(holds(&good));
		assert_eq!(good.stated(), hash_of(&data));
		assert_eq!(good.tables().public, public(&hash_of(&data)));
		// An element that is not what it is held to be.
		assert!(!holds(&made(&data, data[3] + F::ONE)));
		// One program, whatever is hashed.
		let mut other = data.clone();
		other[0] += F::ONE;
		let made = made(&other, data[3]);
		assert!(holds(&made));
		assert_eq!(made.programs(), good.programs());
		assert_ne!(made.stated(), good.stated());
	}

	/// A tree of `2^height` names, and the way up from the one at
	/// `place`: the names, the root, and the hashes beside the way.
	fn named(height: usize, place: usize) -> (Vec<Digest>, Digest, Vec<Digest>) {
		let names: Vec<Digest> = (0..1u8 << height).map(|at| [at + 1; 32]).collect();
		let word: Vec<F> = names.iter().flat_map(halves).collect();
		let tree = Tree::new(&word, 2);
		(names, tree.root(), tree.open(&[place]))
	}

	#[test]
	fn recursion_member() {
		// A name is found to be in a tree, from whichever place it is
		// at: by one program.
		let tables = |name: &Digest, place: u32, siblings: &[Digest], root: &Digest| {
			let alg = &mut Compiler::new([0; 32]);
			// The root comes to the machine as something hashed.
			let (taken, _) = alg.hash(&halves(root));
			let root = Rooted {
				halves: [taken[0], taken[1]],
				digest: *root,
			};
			let held = alg.member(name, place, siblings, &root);
			assert_eq!(held.digest(), *name);
			// The name is read: it is found to be itself.
			let read = alg.add(&held.halves()[0], &held.halves()[1]);
			let sum = halves(name)[0] + halves(name)[1];
			alg.same(&read, &Sym::Const(sum)).unwrap();
			std::mem::replace(alg, Compiler::new([0; 32])).finish([0; 32])
		};
		let mut programs = Vec::new();
		for place in [0usize, 5, 7] {
			let (names, root, siblings) = named(3, place);
			let made = tables(&names[place], place as u32, &siblings, &root);
			assert!(holds(&made), "place {}", place);
			programs.push(made.programs());
			// Another name at that place, or that name at another
			// place, or another root: the rows do not hold.
			assert!(!holds(&tables(&[99; 32], place as u32, &siblings, &root)));
			assert!(!holds(&tables(
				&names[place],
				place as u32 ^ 1,
				&siblings,
				&root
			)));
			assert!(!holds(&tables(
				&names[place],
				place as u32,
				&siblings,
				&[9; 32]
			)));
		}
		assert!(programs.windows(2).all(|two| two[0] == two[1]));
		// A tree of one name is that name's leaf.
		let (names, root, siblings) = named(0, 0);
		assert!(siblings.is_empty());
		assert!(holds(&tables(&names[0], 0, &siblings, &root)));
	}

	#[test]
	fn recursion_two_checks() {
		// Two proofs checked by one pair of tables, each on a
		// transcript of its own.
		let (first, second) = (computed(7), vec![additions(4, 9)]);
		let (proof_a, root_a, state) = proven(&first);
		let (proof_b, root_b, _) = proven(&second);
		assert!(root_b.is_none());
		let tables_a: Vec<Table> = first.iter().map(Whole::table).collect();
		let tables_b: Vec<Table> = second.iter().map(Whole::table).collect();
		let (stated_a, stated_b) = (stated_of(&tables_a), stated_of(&tables_b));
		let both = |a: Option<&Proof>, b: Option<&Proof>| {
			let alg = &mut Compiler::new(state);
			let root = root_a.as_ref().map(Rooted::fixed);
			alg.check(&small(), &stated_a, root.as_ref(), a)?;
			alg.begin(state);
			alg.check(&small(), &stated_b, None, b)?;
			Some(std::mem::replace(alg, Compiler::new([0; 32])).finish_sized([0; 32], 0, 10))
		};
		let made = both(Some(&proof_a), Some(&proof_b)).unwrap();
		assert!(holds(&made));
		// More rows than either check alone: and the hash table as
		// many as was asked.
		let alone = compiled(&first, &proof_a, root_a.as_ref(), state).unwrap();
		assert!(made.used().0 > alone.used().0 && made.used().1 > alone.used().1);
		assert_eq!(made.log_rows().1, 10);
		assert!(made.used().1 <= 1 << 9);
		// From the shapes, the same programs.
		assert_eq!(both(None, None).unwrap().programs(), made.programs());
		// Either proof spoiled: nothing, or rows that do not hold.
		let mut bad = proof_b.clone();
		bad.values[0] += F::ONE;
		assert!(both(Some(&proof_a), Some(&bad)).is_none_or(|made| !holds(&made)));
		let mut bad = proof_a.clone();
		bad.values[0] += F::ONE;
		assert!(both(Some(&bad), Some(&proof_b)).is_none_or(|made| !holds(&made)));
	}

	#[test]
	fn recursion_programs() {
		// The programs go by the shape of what is checked, and by none
		// of its values: another proof of other rows has the same.
		let programs = |seed: u8| {
			let whole = [additions(4, seed)];
			let (proof, root, state) = proven(&whole);
			let checked = compiled(&whole, &proof, root.as_ref(), state).unwrap();
			(checked.programs(), checked.used())
		};
		let (first, used) = programs(1);
		let (second, _) = programs(2);
		assert_eq!(first.0, second.0);
		assert_eq!(first.1, second.1);
		assert_eq!(used, USED, "what a check takes has changed");
	}

	/// How many rows of the machine and of the hash table the check of
	/// a small proof takes: kept here so that a change is seen.
	const USED: (usize, usize) = (18_595, 108);

	/// That the check of `proof`, changed by `alter`, is seen to fail as
	/// it runs, or leaves rows that do not hold.
	fn refused(
		whole: &[Whole],
		proof: &Proof,
		root: Option<&Digest>,
		state: Digest,
		alter: &dyn Fn(&mut Proof),
	) {
		let mut altered = proof.clone();
		alter(&mut altered);
		let checked = compiled(whole, &altered, root, state);
		assert!(checked.is_none_or(|checked| !holds(&checked)));
	}

	#[test]
	fn recursion_refuses() {
		// A proof that is not one is seen not to be as the check runs,
		// or leaves rows that do not hold: for a thing of each kind
		// that a proof has.
		let whole = [additions(4, 3)];
		let (proof, root, state) = proven(&whole);
		let root = root.as_ref();
		refused(&whole, &proof, root, state, &|p| {
			p.parts[0].sums[77] += F::ONE
		});
		refused(&whole, &proof, root, state, &|p| {
			p.opening.leaves[0][0] += F::ONE
		});
		refused(&whole, &proof, root, state, &|p| {
			p.opening.paths[0][0][0] ^= 1
		});
		// And the proof is of the transcript that it was made on.
		let other = Transcript::new(b"other").state();
		refused(&whole, &proof, root, other, &|_| {});
	}

	#[test]
	#[ignore = "slow: every part of a proof, changed in turn"]
	fn recursion_refuses_each() {
		let whole = [additions(4, 3)];
		let (proof, root, state) = proven(&whole);
		let root = root.as_ref();
		let each: [&dyn Fn(&mut Proof); 9] = [
			&|p| p.root[0] ^= 1,
			&|p| p.parts[0].constraints.as_mut().unwrap().ends[1] += F::ONE,
			&|p| p.parts[0].constraints.as_mut().unwrap().rounds[2][0] += F::ONE,
			&|p| p.parts[0].row_ends[0] += F::ONE,
			&|p| p.parts[0].bit_end += F::ONE,
			&|p| p.point_rounds[0][1] += F::ONE,
			&|p| p.values[0] += F::ONE,
			&|p| p.opening.rounds[0] += F::ONE,
			&|p| p.opening.last[1] += F::ONE,
		];
		for alter in each {
			refused(&whole, &proof, root, state, alter);
		}
	}

	#[test]
	#[ignore = "slow: the tables of a check are proven, and the proof checked"]
	fn recursion_proven() {
		// The two tables that the check of a proof leaves, proven
		// together: a proof that a proof was checked.
		let whole = [additions(4, 5)];
		let (proof, root, state) = proven(&whole);
		let checked = compiled(&whole, &proof, root.as_ref(), state).unwrap();
		let tables = checked.tables();
		let both = tables.both();
		let programs = commit_programs(&small(), &both);
		let mut transcript = Transcript::new(b"outer");
		let outer = prove(&small(), &both, Some(&programs), &mut transcript);
		let stated = [Stated::of(&both[0]), Stated::of(&both[1])];
		let takes = |stated: &[Stated]| {
			let mut transcript = Transcript::new(b"outer");
			verify(
				&small(),
				stated,
				Some(&programs.root()),
				&outer,
				&mut transcript,
			)
		};
		assert!(takes(&stated));
		// It is a proof that this proof was checked, and no other: to
		// whoever holds it to what was checked.
		let inner: Vec<Table> = whole.iter().map(Whole::table).collect();
		let held = public(&statement(root.as_ref(), &stated_of(&inner)));
		assert_eq!(stated[0].public, held);
		let other = public(&statement(Some(&[1; 32]), &stated_of(&inner)));
		let wrong = Stated {
			public: &other,
			..stated[0]
		};
		assert!(!takes(&[wrong, stated[1]]));
	}
}
