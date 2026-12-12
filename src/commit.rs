//! The commitment to a multilinear polynomial, and the proof of what
//! it is at a point: BaseFold's way (Zeilberger, Chen and Fisch) on
//! the code and the folding of [`crate::code`], as Diamond and Posen
//! have it for this kind of field (FRI-Binius).
//!
//! A polynomial is its values on the cube ([`crate::multilinear`]). To
//! commit to it is to take those values as a message, and give the
//! root of the tree over the message's codeword ([`commit`]). The
//! codeword is some times as long as the message, and two messages'
//! codewords differ nearly everywhere: so the root holds its maker to
//! one polynomial, and a few places of the word are enough to check
//! it by.
//!
//! # The opening
//!
//! The claim is that the polynomial `f` is `v` at a point `z`: that
//! the sum of `f`'s values, each under the weight of `z` at its
//! corner, is `v`. It is proven a variable at a time, the lowest
//! first, as a sumcheck is ([`crate::sumcheck`], whose way with
//! weights this is). In round `i` what is left to sum, over the
//! variables after `i`, is a line in variable `i`: the prover sends
//! what the line rises by, the claim gives where it begins, and a
//! challenge `r_i` makes the claim that of the line at `r_i`.
//!
//! The same challenge folds the codeword ([`Code::fold`]): what it is
//! folded to is the codeword of `f` with that variable set to `r_i`.
//! Every few rounds the prover commits to what the word has become.
//! When few enough values are left the prover sends them, and no more
//! is committed: they are a polynomial of the variables that are
//! left, and the claim must be what it is at the rest of `z`.
//!
//! Then the queries. Each names a leaf of the first word at random.
//! The leaf is opened and folded by the rounds' challenges to one
//! entry of the next word that was committed; the leaf of that word
//! which the entry lies in is opened, with the entry as it was just
//! made and the others as they are sent, and is folded in its turn;
//! and the last is found in the codeword of the values that were
//! sent, which the verifier makes for itself. A prover whose first word is
//! far from every codeword, or whose later words are not what the
//! one before folds to, is found out by each query with a chance that
//! goes by the code's rate: so there are enough of them.
//!
//! # A polynomial that joins
//!
//! A second polynomial, of fewer variables and committed to
//! beforehand, can be opened with the first: at the same point, as far
//! as it has variables, which are the first's highest
//! ([`commit_joiner`]). The claims are both made before anything else:
//! whoever calls has them in the transcript.
//! When the first has been folded down to the second's variables, a
//! challenge is drawn, and the second is added under it: its values to
//! what is left of the first's, its codeword to the word, and its
//! claimed value to the claim. From there the opening is of the sum,
//! which is one polynomial under one weight.
//!
//! No word is committed to where it joins, unless one would be there
//! anyway. A query's leaf, of the word last committed to, is folded as
//! far as that round, to some entries that lie side by side: the
//! second's word is opened at the same entries, a leaf of its own
//! tree; they are added under the challenge; and the folding goes on.
//! So a second polynomial costs an opening one tree's leaves and ways
//! up, and no tree more of the first's.
//!
//! The second's codeword has to be of the code that the first's word
//! is in when it has been folded so often: so it is committed for
//! joining after that many rounds, and no other number.
//!
//! This is how a proof opens its witness and its circuit's fixed
//! program together. A sum of the two under weights that differ is
//! first brought to one point by a sumcheck of its own, as
//! `docs/proof.md` says, and why.
//!
//! # How it can go wrong, and what is done about it
//!
//! The level is that of `docs/proof.md`: every challenge is to let a
//! false proof by with a chance of `2^-round_bits` at most
//! ([`Params::proven`] makes that 125, for 124 bits). Counted with
//! what is proven, and with nothing that is only thought to be so:
//!
//! - **A round's challenge** does two things, and may fail at either.
//!   The line that is sent is false and the challenge is where it
//!   meets the true one: one chance in the `2^128` elements. Or the
//!   word was far from the code and the challenge folds it to one
//!   that is near: `n` chances, for a word of `n` entries (the gap of
//!   Ben-Sasson, Carmon, Ishai, Kopparty and Saraf, as far as half the
//!   code's distance). Together, `n + 1`.
//! - **The challenge by which a polynomial joins** likewise: a false
//!   value that it hides, one chance; a far word that it brings near,
//!   `n`.
//! - Where that is more than the level allows, the prover is made to
//!   work for the challenge ([`Transcript::grind`]) by the bits it is
//!   short ([`Params::charge`]): which counts work as chance, and is
//!   an assumption.
//! - **A query** that looks at a word which is far, or is not what
//!   the last folds to, passes with a chance of `(1 + rate) / 2` at
//!   most: so it is worth `1 - log2(1 + rate)` bits, never a whole
//!   one ([`QUERY_MICROBITS`]). The bits that the queries are short
//!   of the level are worked for before they are drawn.
//!
//! The charge for folding is by the length of the word that is
//! folded. The papers that give the gap for many rounds at once
//! (Diamond and Posen; Diamond and Gruen) would have it by the length
//! of the word that it is folded to, some rounds on, which is less:
//! what is charged here is safe by either, and costs the prover more
//! hashing than it might.

use crate::alg::{self, Alg, Field, Script};
use crate::code::Code;
use crate::field::F;
use crate::hash::Digest;
use crate::merkle::{self, LEAF_MOST, Tree};
use crate::multilinear::{eq_table, fold};
use crate::par::{self, LEAST};
use crate::transcript::Transcript;

/// What a query is worth, in millionths of a bit, when a codeword is
/// `2^(i+1)` times as long as its message: `1 - log2(1 + 2^-(i+1))`,
/// rounded down. They are kept as whole numbers so that nothing that
/// is not exact decides how many queries there are.
pub const QUERY_MICROBITS: [u64; 8] = [
	415_037, 678_071, 830_074, 912_537, 955_605, 977_632, 988_772, 994_375,
];

/// How many bits are worked for before the queries are drawn, where
/// the level asks as many: each takes a query or more off a proof, and
/// costs the prover twice the hashing of the one before.
pub const QUERY_BITS: u32 = 20;

/// How a commitment is made and opened. Whoever commits, whoever opens
/// and whoever checks must have the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
	/// How many variables the polynomial has.
	pub variables: usize,
	/// How many times as long as its message a codeword is, as a power
	/// of two.
	pub log_rate: usize,
	/// How many rounds there are between one word that is committed to
	/// and the next: a leaf has an entry for each way those rounds can
	/// go.
	pub arity: usize,
	/// How many variables are left when what remains of the polynomial
	/// is sent as it is.
	pub last: usize,
	/// The round before which a second polynomial joins, if one does:
	/// it has that many variables fewer.
	pub join: Option<usize>,
	/// How many queries there are.
	pub queries: usize,
	/// How many bits are worked for before the queries are drawn.
	pub query_bits: u32,
	/// How unlikely each challenge is to let a false proof by, as a
	/// power of two.
	pub round_bits: u32,
}

/// Where the words of an opening are committed to, which follows from
/// its parameters.
struct Plan {
	/// How long the first word is, as a power of two.
	log_len: usize,
	/// How many rounds there are before what is left is sent.
	rounds: usize,
	/// The rounds before which the word, as it then is, is committed
	/// to: the first is round nothing, the commitment itself.
	commits: Vec<usize>,
}

impl Plan {
	/// The round at which the word of the tree `tree` gives way to the
	/// next that is committed to, or to what is sent.
	fn end(&self, tree: usize) -> usize {
		self.commits.get(tree + 1).copied().unwrap_or(self.rounds)
	}

	/// How many entries a leaf of the tree `tree` has, as a power of
	/// two: one for each way that the rounds it lasts for can go.
	fn leaf_log(&self, tree: usize) -> usize {
		self.end(tree) - self.commits[tree]
	}

	/// How many leaves the tree `tree` has, as a power of two.
	fn height(&self, tree: usize) -> usize {
		self.log_len - self.end(tree)
	}

	/// The leaf of the tree `tree` that the query of the leaf `query`
	/// of the first tree comes to. It is also the entry, of the word
	/// after, that the leaf is folded to.
	fn leaf(&self, tree: usize, query: usize) -> usize {
		query >> (self.end(tree) - self.end(0))
	}

	/// The tree in whose rounds a polynomial joins before the round
	/// `join`: the last that is committed to before that round. Its
	/// leaves are folded as far as that round, the second polynomial's
	/// entries are added to what they have come to, and the rest of
	/// the folding is of the sum.
	fn joined(&self, join: usize) -> usize {
		let before = self.commits.iter().rposition(|round| *round < join);
		before.expect("a word is committed to before one joins")
	}

	/// The leaves of the tree `tree` that `queries` come to: each once,
	/// and rising.
	fn places(&self, tree: usize, queries: &[usize]) -> Vec<usize> {
		let mut places: Vec<usize> = queries.iter().map(|q| self.leaf(tree, *q)).collect();
		places.sort_unstable();
		places.dedup();
		places
	}
}

impl Params {
	/// The parameters for a polynomial of `variables` variables at the
	/// level `level`, as `docs/proof.md` defines one, with codewords
	/// `2^log_rate` times as long as their messages.
	pub fn proven(variables: usize, log_rate: usize, level: u32) -> Self {
		assert!((1..=8).contains(&log_rate), "no such rate");
		assert!(level < 128, "more than the field has");
		let params = Self {
			variables,
			log_rate,
			arity: 4,
			last: 8,
			join: None,
			queries: 0,
			query_bits: 0,
			round_bits: level + 1,
		};
		params.with_query_bits(QUERY_BITS)
	}

	/// The same, with `bits` bits worked for before the queries are
	/// drawn, and as many queries as are then wanted: fewer for more
	/// work. It is for a proof whose size is of more account than the
	/// time that it takes to make.
	pub fn with_query_bits(mut self, bits: u32) -> Self {
		assert!((1..=8).contains(&self.log_rate), "no such rate");
		self.query_bits = bits.min(self.round_bits);
		let wanted = u64::from(self.round_bits - self.query_bits) * 1_000_000;
		let queries = wanted.div_ceil(QUERY_MICROBITS[self.log_rate - 1]);
		self.queries = queries.max(1) as usize;
		self
	}

	/// The same, with a second polynomial of `variables` variables to
	/// join.
	pub fn joined_by(mut self, variables: usize) -> Self {
		assert!(variables < self.variables, "one that is no smaller");
		self.join = Some(self.variables - variables);
		self
	}

	/// How many bits a challenge is to be worked for, when it may turn
	/// a word of `2^log_len` entries that is far from the code into one
	/// that is near, and may hide one false value besides.
	pub fn charge(&self, log_len: usize) -> u32 {
		(self.round_bits + log_len as u32 + 1).saturating_sub(128)
	}

	/// Where the words are committed to. Parameters that nothing can
	/// be made with are a mistake of whoever calls.
	fn plan(&self) -> Plan {
		assert!(self.variables + self.log_rate < 64, "a word too long");
		assert!(self.log_rate >= 1, "a code that adds nothing");
		assert!(
			self.arity >= 1 && 1 << self.arity <= LEAF_MOST,
			"no such leaves"
		);
		assert!(self.queries >= 1, "no queries");
		assert!(self.query_bits <= 64, "more work than can be asked");
		let rounds = self.variables.saturating_sub(self.last);
		let commits: Vec<usize> = (0..rounds.max(1)).step_by(self.arity).collect();
		if let Some(join) = self.join {
			assert!(0 < join && join < rounds, "nowhere for one to join");
		}
		Plan {
			log_len: self.variables + self.log_rate,
			rounds,
			commits,
		}
	}
}

/// What whoever commits keeps of a commitment, to open it with: the
/// polynomial, its codeword and the tree over that.
pub struct Committed {
	values: Vec<F>,
	word: Vec<F>,
	tree: Tree,
}

impl Committed {
	/// The commitment: what is given, to be held to the polynomial.
	pub fn root(&self) -> Digest {
		self.tree.root()
	}
}

/// Commits to the polynomial whose values on the cube are `values`.
pub fn commit(params: &Params, values: Vec<F>) -> Committed {
	let plan = params.plan();
	assert!(
		values.len() == 1 << params.variables,
		"values of another length"
	);
	let word = Code::new(plan.log_len).encode(&values);
	let tree = Tree::new(&word, 1 << plan.leaf_log(0));
	Committed { values, word, tree }
}

/// Commits to a polynomial that is to join the opening of one that is
/// committed to with `params`: its values on the cube are `values`.
/// It is a commitment for that and nothing else.
pub fn commit_joiner(params: &Params, values: Vec<F>) -> Committed {
	let plan = params.plan();
	let join = params.join.expect("nowhere for one to join");
	assert!(
		values.len() == 1 << (params.variables - join),
		"values of another length"
	);
	let word = Code::new(plan.log_len).encode_from(&values, join);
	// A query wants the entries that a leaf of the first's tree has
	// come to when this joins: so those are a leaf of this one's.
	let leaf = plan.end(plan.joined(join)) - join;
	let tree = Tree::new(&word, 1 << leaf);
	Committed { values, word, tree }
}

/// The proof of what a committed polynomial is at a point.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opening {
	/// For each round, what its line rises by.
	pub rounds: Vec<F>,
	/// The numbers found for the challenges that are worked for, in the
	/// order that they are drawn.
	pub nonces: Vec<u64>,
	/// The roots of the words committed to after the first.
	pub roots: Vec<Digest>,
	/// What is left of the polynomial after the last round: its values.
	pub last: Vec<F>,
	/// For each tree, the entries of the leaves that the queries come
	/// to: each leaf once, in the order of their places. In a tree
	/// after the first, an entry that a leaf of the tree before is
	/// folded to is left out: whoever checks makes it.
	pub leaves: Vec<Vec<F>>,
	/// For each tree, what shows those leaves to be of it.
	pub paths: Vec<Vec<Digest>>,
	/// The entries of the word of the polynomial that joins, where the
	/// queries want them, in the order of their places.
	pub joined: Vec<F>,
	/// What shows those entries to be of it.
	pub joined_path: Vec<Digest>,
}

impl Opening {
	/// An opening of the shape that one made with `params` has, as far
	/// as that goes by the parameters, with nothing in it: what stands
	/// in an opening's place where only its shape is wanted. The
	/// leaves that the queries open are not in it: how many there are
	/// goes by where the queries fall.
	pub fn shaped(params: &Params) -> Self {
		let plan = params.plan();
		// A number for each challenge that is worked for.
		let mut nonces = 0;
		for round in 0..plan.rounds {
			let worked = usize::from(params.charge(plan.log_len - round) > 0);
			let joins = params.join == Some(round);
			nonces += worked * (1 + usize::from(joins));
		}
		nonces += usize::from(params.query_bits > 0);
		Self {
			rounds: vec![F::ZERO; plan.rounds],
			nonces: vec![0; nonces],
			roots: vec![[0; 32]; plan.commits.len() - 1],
			last: vec![F::ZERO; 1 << (params.variables - plan.rounds)],
			..Self::default()
		}
	}

	/// How many bytes the opening is, when each part is written as it
	/// is: an element in 16 bytes, a number in 8, a hash in 32.
	pub fn size(&self) -> usize {
		let leaves: usize = self.leaves.iter().map(|leaves| leaves.len()).sum();
		let paths: usize = self.paths.iter().map(|path| path.len()).sum();
		let elements = self.rounds.len() + self.last.len() + leaves + self.joined.len();
		let hashes = self.roots.len() + paths + self.joined_path.len();
		F::BYTES * elements + 8 * self.nonces.len() + 32 * hashes
	}
}

/// A challenge, as its maker has it: worked for by `bits` bits, if any,
/// with the number that was found kept in `nonces`.
pub(crate) fn drawn(transcript: &mut Transcript, bits: u32, nonces: &mut Vec<u64>) -> F {
	if bits == 0 {
		return transcript.challenge();
	}
	let (nonce, challenge) = transcript.grind(bits);
	nonces.push(nonce);
	challenge
}

/// The leaves of the first tree that the queries are of.
fn queries(params: &Params, plan: &Plan, transcript: &mut Transcript) -> Vec<usize> {
	let query = |_| transcript.index(plan.height(0) as u32) as usize;
	(0..params.queries).map(query).collect()
}

/// Proves what the polynomial of `committed` is at `point`: and, if
/// `joiner` is there, what its polynomial is at the point's last
/// coordinates, as many as it has variables. Both roots, the point,
/// and what the two polynomials are claimed to be there, are to be
/// what the transcript already has: a value that it has not could be
/// chosen to suit the challenges.
pub fn open(
	params: &Params,
	committed: &Committed,
	joiner: Option<&Committed>,
	point: &[F],
	transcript: &mut Transcript,
) -> Opening {
	let plan = params.plan();
	assert!(point.len() == params.variables, "a point of another length");
	assert!(
		joiner.is_some() == params.join.is_some(),
		"one to join, or none"
	);
	let code = Code::new(plan.log_len);

	let mut opening = Opening::default();
	let mut values = committed.values.clone();
	// The weights of the corners of the variables after the round's
	// own, as in a sumcheck under weights.
	let mut weights = eq_table(point.get(1..).unwrap_or(&[]));
	// The words committed to after the first, each with its tree: and
	// the word as it now is, when it is not one of those.
	let mut stages: Vec<(Vec<F>, Tree)> = Vec::new();
	let mut word = Vec::new();
	for round in 0..plan.rounds {
		let log_len = plan.log_len - round;
		if let (Some(join), Some(joiner)) = (params.join, joiner)
			&& join == round
		{
			// The second polynomial joins: its values, and its word to
			// the word as it now is.
			let theta = drawn(transcript, params.charge(log_len), &mut opening.nonces);
			for (value, other) in values.iter_mut().zip(&joiner.values) {
				*value += theta * *other;
			}
			par::chunks(&mut word, 1, LEAST, |from, part| {
				for (entry, other) in part.iter_mut().zip(&joiner.word[from..]) {
					*entry += theta * *other;
				}
			});
		}
		let commits = plan.commits.contains(&round);
		if commits && round > 0 {
			let tree = Tree::new(&word, 1 << plan.leaf_log(stages.len() + 1));
			transcript.absorb(&tree.root());
			opening.roots.push(tree.root());
			stages.push((std::mem::take(&mut word), tree));
		}
		// What the round's line rises by: over the corners of the
		// variables after, what the two values that differ in the
		// round's variable differ by.
		let parts = par::ranges(weights.len(), LEAST, |corners| {
			let rise = |sum: F, corner: usize| {
				sum + weights[corner] * (values[2 * corner] + values[2 * corner + 1])
			};
			corners.fold(F::ZERO, rise)
		});
		let rise = parts.into_iter().fold(F::ZERO, |sum, part| sum + part);
		transcript.absorb_elements(&[rise]);
		opening.rounds.push(rise);
		let r = drawn(transcript, params.charge(log_len), &mut opening.nonces);
		fold(&mut values, r);
		// A word that is committed to is kept as it is, for the
		// queries: what it is folded to is made beside it.
		if commits {
			let from = stages.last().map_or(&committed.word, |(word, _)| word);
			word = code.folded(from, round, r);
		} else {
			code.fold(&mut word, round, r);
		}
		for corner in 0..weights.len() / 2 {
			weights[corner] = weights[2 * corner] + weights[2 * corner + 1];
		}
		weights.truncate(weights.len() / 2);
	}
	transcript.absorb_elements(&values);
	opening.last = values;

	drawn(transcript, params.query_bits, &mut opening.nonces);
	let queries = queries(params, &plan, transcript);
	// The entries of a word that the leaves of the word before were
	// folded to: whoever checks has made them, and is not sent them.
	let mut made: Vec<usize> = Vec::new();
	for tree in 0..plan.commits.len() {
		let places = plan.places(tree, &queries);
		let (word, hashes) = match tree {
			0 => (&committed.word, &committed.tree),
			after => (&stages[after - 1].0, &stages[after - 1].1),
		};
		let leaf = 1 << plan.leaf_log(tree);
		let entries = places
			.iter()
			.flat_map(|place| place * leaf..(place + 1) * leaf);
		let sent = entries.filter(|entry| made.binary_search(entry).is_err());
		opening.leaves.push(sent.map(|entry| word[entry]).collect());
		opening.paths.push(hashes.open(&places));
		// A leaf is folded to the entry, of the next word, at its own
		// place.
		made = places;
	}
	if let (Some(join), Some(joiner)) = (params.join, joiner) {
		let tree = plan.joined(join);
		let places = plan.places(tree, &queries);
		let leaf = 1usize << (plan.end(tree) - join);
		let entries = places
			.iter()
			.flat_map(|place| place * leaf..(place + 1) * leaf);
		opening.joined = entries.map(|entry| joiner.word[entry]).collect();
		opening.joined_path = joiner.tree.open(&places);
	}
	opening
}

/// A tree whose leaves are to be shown, as whoever checks an opening
/// asks for them.
pub struct Leaves<'a, R> {
	/// Which of the opening's trees it is: the first is nothing.
	pub tree: usize,
	pub root: &'a R,
	/// How many leaves it has, and how many entries a leaf, each as a
	/// power of two.
	pub height: usize,
	pub leaf: usize,
	/// How many of a query's lowest bits are cut off to give the place
	/// of its leaf in this tree.
	pub shift: usize,
}

/// What shows the leaves that the queries of an opening come to, to a
/// verifier over the arithmetic `A`: there is one kind for each kind
/// of arithmetic, as there is of transcript ([`crate::alg`]).
pub trait Opens<A: Alg, S: Script<A>> {
	/// For each of `queries`, the entries of the leaf of `tree` that it
	/// comes to, which are shown to be of the tree. In a tree after the
	/// first, `made` has for each query the entry that the leaf of the
	/// tree before was folded to: it is one of the leaf's, at the place
	/// that the query's bits say, and the leaf is of the tree only with
	/// it there.
	fn leaves(
		&mut self,
		alg: &mut A,
		tree: &Leaves<S::Root>,
		queries: &[S::Index],
		made: Option<&[A::V]>,
	) -> Option<Vec<Vec<A::V>>>;

	/// A query's place, less its `shift` lowest bits, as an element:
	/// its bits each at its power of `x`.
	fn place(&mut self, alg: &mut A, query: &S::Index, shift: usize) -> A::V;
}

/// The leaves of an opening as it is sent: each tree's together, with
/// what the ways up share left out.
pub struct Shown<'a>(pub &'a Opening);

impl Opens<Field, Transcript> for Shown<'_> {
	fn leaves(
		&mut self,
		_: &mut Field,
		tree: &Leaves<Digest>,
		queries: &[u64],
		made: Option<&[F]>,
	) -> Option<Vec<Vec<F>>> {
		let leaf = 1usize << tree.leaf;
		let place = |query: &u64| (*query >> tree.shift) as usize;
		let mut places: Vec<usize> = queries.iter().map(place).collect();
		places.sort_unstable();
		places.dedup();
		// The entries that were made, each with its place in the word:
		// the place of the leaf before, which is the query's with fewer
		// bits cut off.
		let mut made: Vec<(usize, F)> = match made {
			Some(made) => {
				let before = |query: &u64| (*query >> (tree.shift - tree.leaf)) as usize;
				queries
					.iter()
					.map(before)
					.zip(made.iter().copied())
					.collect()
			}
			None => Vec::new(),
		};
		made.sort_unstable_by_key(|(entry, _)| *entry);
		made.dedup_by_key(|(entry, _)| *entry);
		// The first tree's leaves are sent whole, and the programs'
		// tree is by itself: the rest are the opening's, in order.
		let (given, path) = match tree.tree {
			JOINER => (&self.0.joined, &self.0.joined_path),
			at => (self.0.leaves.get(at)?, self.0.paths.get(at)?),
		};
		if given.len() + made.len() != places.len() * leaf {
			return None;
		}
		let mut given = given.iter().copied();
		let mut known = made.iter().copied().peekable();
		let mut whole = Vec::with_capacity(places.len());
		for place in &places {
			let mut entries = Vec::with_capacity(leaf);
			for entry in place * leaf..(place + 1) * leaf {
				let made = known.next_if(|(at, _)| *at == entry);
				entries.push(match made {
					Some((_, value)) => value,
					None => given.next()?,
				});
			}
			whole.push(entries);
		}
		let hashes = whole.iter().map(|entries| merkle::leaf(entries));
		let leaves: Vec<(usize, Digest)> = places.iter().copied().zip(hashes).collect();
		if !merkle::verify(tree.root, tree.height, &leaves, path) {
			return None;
		}
		let of = |query: &u64| Some(whole[places.binary_search(&place(query)).ok()?].clone());
		queries.iter().map(of).collect()
	}

	fn place(&mut self, _: &mut Field, query: &u64, shift: usize) -> F {
		F(u128::from(*query >> shift))
	}
}

/// The number that the tree of the polynomial that joins goes by, in
/// what is asked of an [`Opens`]: it is none of the opening's own.
pub const JOINER: usize = usize::MAX;

/// Whether `opening` shows the polynomial committed to as `root` to be
/// `value` at `point`: and, if `joiner` is there, the polynomial
/// committed to as its root to be its value at the point's last
/// coordinates. Both roots, the point and the values are to be what
/// the transcript already has. Nothing that an opening holds can make
/// this fail otherwise than by saying no.
pub fn verify(
	params: &Params,
	root: &Digest,
	joiner: Option<(&Digest, F)>,
	point: &[F],
	value: F,
	opening: &Opening,
	transcript: &mut Transcript,
) -> bool {
	assert!(point.len() == params.variables, "a point of another length");
	assert!(
		joiner.is_some() == params.join.is_some(),
		"one to join, or none"
	);
	// What is asked for is all that an opening may hold.
	let trees = params.plan().commits.len();
	let joined =
		params.join.is_some() || opening.joined.is_empty() && opening.joined_path.is_empty();
	if opening.leaves.len() != trees || opening.paths.len() != trees || !joined {
		return false;
	}
	let joiner = joiner.as_ref().map(|(root, value)| (*root, value));
	let shown = &mut Shown(opening);
	check(
		&mut Field, transcript, shown, params, root, joiner, point, &value, opening,
	)
	.is_some()
}

/// Checks an opening: [`verify`] is this over the field's arithmetic,
/// with the leaves as the opening has them. It is written over any
/// arithmetic, its transcript and what shows it leaves
/// ([`crate::alg`]). `opening` is read here for what the prover sends
/// in the rounds: its leaves are `opens`'s to show.
#[allow(clippy::too_many_arguments)]
pub fn check<A: Alg, S: Script<A>, O: Opens<A, S>>(
	alg: &mut A,
	script: &mut S,
	opens: &mut O,
	params: &Params,
	root: &S::Root,
	joiner: Option<(&S::Root, &A::V)>,
	point: &[A::V],
	value: &A::V,
	opening: &Opening,
) -> Option<()> {
	let plan = params.plan();
	assert!(point.len() == params.variables, "a point of another length");
	assert!(
		joiner.is_some() == params.join.is_some(),
		"one to join, or none"
	);
	let trees = plan.commits.len();
	let shaped = opening.rounds.len() == plan.rounds
		&& opening.roots.len() == trees - 1
		&& opening.last.len() == 1 << (params.variables - plan.rounds);
	if !shaped {
		return None;
	}
	let mut nonces = opening.nonces.iter().copied();
	let mut roots = vec![root.clone()];
	let mut claim = value.clone();
	let mut challenges = Vec::with_capacity(plan.rounds);
	let mut theta = alg.zero();
	for (round, (coordinate, rise)) in point.iter().zip(&opening.rounds).enumerate() {
		let bits = params.charge(plan.log_len - round);
		if let (Some(join), Some((_, joined))) = (params.join, joiner)
			&& join == round
		{
			theta = script.ground(alg, bits, || nonces.next())?;
			claim = alg.add_mul(&claim, &theta, joined);
		}
		if plan.commits.contains(&round) && round > 0 {
			let root = script.root(alg, &opening.roots[roots.len() - 1]);
			roots.push(root);
		}
		let rise = script.absorb_elements(alg, &[*rise]).swap_remove(0);
		let r = script.ground(alg, bits, || nonces.next())?;
		// The line begins where the claim makes it begin: at the
		// claim, less what it rises by as far as the point's
		// coordinate. So at the challenge it is the claim and the rise
		// from the one to the other.
		let along = alg.add(coordinate, &r);
		claim = alg.add_mul(&claim, &along, &rise);
		challenges.push(r);
	}
	let last = script.absorb_elements(alg, &opening.last);
	let left = alg::evaluate(alg, &last, &point[plan.rounds..]);
	alg.same(&left, &claim)?;
	script.ground(alg, params.query_bits, || nonces.next())?;
	if nonces.next().is_some() {
		return None;
	}

	// Tree by tree, from the first word down: the leaves that the
	// queries come to are of the tree, and each is folded to an entry
	// of the next word, which the leaf that it lies in is then shown
	// with.
	let queries: Vec<S::Index> = (0..params.queries)
		.map(|_| script.index(alg, plan.height(0) as u32))
		.collect();
	let code = Code::new(plan.log_len);
	let mut made: Option<Vec<A::V>> = None;
	// A place in a word that has been folded is, in the word as it
	// first was, so many bits further up: as an element, so many
	// powers of `x`.
	let up = |alg: &mut A, opens: &mut O, query: &S::Index, shift: usize, layer: usize| {
		let place = opens.place(alg, query, shift);
		alg.scale(&place, F(1 << layer))
	};
	for (tree, root) in roots.iter().enumerate() {
		let (from, to) = (plan.commits[tree], plan.end(tree));
		let shift = to - plan.end(0);
		let leaves = Leaves {
			tree,
			root,
			height: plan.height(tree),
			leaf: plan.leaf_log(tree),
			shift,
		};
		let entries = opens.leaves(alg, &leaves, &queries, made.as_deref())?;
		// If the second polynomial joins in this tree's rounds, each
		// query has the entries of its word that go with the leaf: as
		// many as the leaf has come to when it joins.
		let joins = params.join.filter(|join| from < *join && *join <= to);
		let joined = match (joins, joiner) {
			(Some(join), Some((root, _))) => {
				let leaves = Leaves {
					tree: JOINER,
					root,
					height: plan.height(tree),
					leaf: to - join,
					shift,
				};
				Some((join, opens.leaves(alg, &leaves, &queries, None)?))
			}
			_ => None,
		};
		let mut folded = Vec::with_capacity(queries.len());
		for (at, (query, entries)) in queries.iter().zip(&entries).enumerate() {
			let y = up(alg, opens, query, shift, to);
			folded.push(match &joined {
				Some((join, joined)) => {
					// Folded as far as where it joins; the second's
					// entries added, each under the challenge; and the
					// sum folded the rest of the way.
					let before = &challenges[from..*join];
					let mut left = code.fold_runs(alg, from, &y, entries, before);
					for (value, more) in left.iter_mut().zip(&joined[at]) {
						*value = alg.add_mul(value, &theta, more);
					}
					code.fold_run(alg, *join, &y, &left, &challenges[*join..to])
				}
				None => code.fold_run(alg, from, &y, entries, &challenges[from..to]),
			});
		}
		made = Some(folded);
	}
	// And what the last leaves are folded to is in the codeword of what
	// was sent: the polynomial that was sent, at each query's place.
	let shift = plan.rounds - plan.end(0);
	for (query, value) in queries.iter().zip(made?) {
		let y = up(alg, opens, query, shift, plan.rounds);
		let sent = code.entry_at(alg, plan.rounds, &y, &last);
		alg.same(&sent, &value)?;
	}
	Some(())
}

#[cfg(test)]
mod test {
	use crate::code::Code;
	use crate::commit::{
		Committed, Opening, Params, QUERY_BITS, QUERY_MICROBITS, commit, commit_joiner, open,
		verify,
	};
	use crate::field::F;
	use crate::merkle::Tree;
	use crate::multilinear::evaluate;
	use crate::testing::elements;
	use crate::transcript::Transcript;

	/// Parameters for a test: small, and with no work asked.
	fn small(variables: usize, log_rate: usize, arity: usize, last: usize) -> Params {
		Params {
			variables,
			log_rate,
			arity,
			last,
			join: None,
			queries: 12,
			query_bits: 0,
			round_bits: 0,
		}
	}

	/// The claims, as whoever calls takes them into the transcript
	/// before an opening.
	fn claims(value: F, joined: Option<F>) -> Vec<F> {
		std::iter::once(value).chain(joined).collect()
	}

	/// What a test opens: a polynomial that is committed to, perhaps
	/// one that joins it, a point, and what each is there.
	struct Case {
		params: Params,
		committed: Committed,
		joiner: Option<Committed>,
		point: Vec<F>,
		value: F,
		joined: Option<F>,
	}

	impl Case {
		fn new(params: Params, seed: u8) -> Self {
			let values = elements(seed, 1 << params.variables);
			let point = elements(seed ^ 0x55, params.variables);
			let value = evaluate(&values, &point);
			let committed = commit(&params, values);
			let (mut joiner, mut joined) = (None, None);
			if let Some(join) = params.join {
				let values = elements(seed ^ 0xaa, 1 << (params.variables - join));
				joined = Some(evaluate(&values, &point[join..]));
				joiner = Some(commit_joiner(&params, values));
			}
			Self {
				params,
				committed,
				joiner,
				point,
				value,
				joined,
			}
		}

		/// The opening, and the transcript as it leaves it.
		fn open(&self) -> (Opening, Transcript) {
			let mut transcript = Transcript::new(b"opening");
			transcript.absorb_elements(&claims(self.value, self.joined));
			let joiner = self.joiner.as_ref();
			let opening = open(
				&self.params,
				&self.committed,
				joiner,
				&self.point,
				&mut transcript,
			);
			(opening, transcript)
		}

		/// Whether `opening` is taken for the claims `value` and
		/// `joined`.
		fn takes(&self, opening: &Opening, value: F, joined: Option<F>) -> bool {
			let root = self.joiner.as_ref().map(|joiner| joiner.root());
			let joiner = root.as_ref().zip(joined);
			let mut transcript = Transcript::new(b"opening");
			transcript.absorb_elements(&claims(value, joined));
			verify(
				&self.params,
				&self.committed.root(),
				joiner,
				&self.point,
				value,
				opening,
				&mut transcript,
			)
		}

		/// Whether `opening` is taken for what is true.
		fn holds(&self, opening: &Opening) -> bool {
			self.takes(opening, self.value, self.joined)
		}
	}

	#[test]
	fn commit_proven() {
		// The number of queries that the prototype came to, at its
		// level and rate: 155 are 105.1 bits, and 20 are worked for.
		let params = Params::proven(24, 2, 124);
		assert_eq!(
			(params.queries, params.query_bits, params.round_bits),
			(155, 20, 125)
		);
		assert_eq!((params.arity, params.last, params.join), (4, 8, None));
		let bits = 155 * QUERY_MICROBITS[1] + 20_000_000;
		assert!((125_000_000..125_000_000 + QUERY_MICROBITS[1]).contains(&bits));
		// A lower rate asks fewer, a higher level more.
		assert_eq!(Params::proven(24, 3, 124).queries, 127);
		assert_eq!(Params::proven(24, 1, 124).queries, 253);
		assert_eq!(Params::proven(24, 2, 126).queries, 158);
		// More work before the queries, and fewer of them.
		let published = params.with_query_bits(24);
		assert_eq!((published.queries, published.query_bits), (149, 24));
		assert_eq!(params.with_query_bits(0).queries, 185);
		// A level so low that work alone meets it still asks one.
		let low = Params::proven(4, 2, 10);
		assert_eq!((low.queries, low.query_bits), (1, 11));
		assert_eq!(QUERY_BITS, 20);
		// And one that joins says where.
		assert_eq!(params.joined_by(20).join, Some(4));
	}

	#[test]
	fn commit_microbits() {
		// What a query is worth, by the logarithm that it is.
		for (i, microbits) in QUERY_MICROBITS.iter().enumerate() {
			let rate = 0.5f64.powi(i as i32 + 1);
			let worth = 1.0 - (1.0 + rate).log2();
			assert_eq!(
				*microbits,
				(worth * 1e6).floor() as u64,
				"rate 2^-{}",
				i + 1
			);
		}
	}

	#[test]
	fn commit_charge() {
		// A challenge has one chance in `2^128` for each entry of the
		// word and one more: at the prototype's level a word of `2^26`
		// entries is 24 bits short, and one of four entries none.
		let params = Params::proven(24, 2, 124);
		assert_eq!(params.charge(26), 24);
		assert_eq!(params.charge(3), 1);
		assert_eq!(params.charge(2), 0);
		assert_eq!(params.charge(0), 0);
		assert_eq!(small(4, 1, 2, 0).charge(40), 0);
	}

	#[test]
	fn commit_plan() {
		// A word is committed to every few rounds, until what is left
		// is sent: and where one joins.
		let plan = Params::proven(24, 2, 124).plan();
		assert_eq!((plan.log_len, plan.rounds), (26, 16));
		assert_eq!(plan.commits, [0, 4, 8, 12]);
		let leaves: Vec<usize> = (0..4).map(|tree| plan.leaf_log(tree)).collect();
		assert_eq!(leaves, [4, 4, 4, 4]);
		let heights: Vec<usize> = (0..4).map(|tree| plan.height(tree)).collect();
		assert_eq!(heights, [22, 18, 14, 10]);
		// A query's leaf, tree by tree, is its place less the bits
		// that each fold takes.
		let places: Vec<usize> = (0..4).map(|tree| plan.leaf(tree, 0x2abcde)).collect();
		assert_eq!(places, [0x2abcde, 0x2abcd, 0x2abc, 0x2ab]);
		assert_eq!(plan.places(1, &[0x35, 0x12, 0x3f, 0x10]), [1, 3]);

		// Rounds that are not a whole number of arities: the last
		// leaves are smaller.
		let plan = small(9, 1, 4, 3).plan();
		assert_eq!((plan.rounds, plan.commits.clone()), (6, vec![0, 4]));
		assert_eq!((plan.leaf_log(0), plan.leaf_log(1)), (4, 2));
		// One that joins makes no commitment more: it joins in the
		// rounds of the tree that was last committed to before it, at
		// the end of them or within.
		let plan = small(9, 1, 4, 3).joined_by(7).plan();
		assert_eq!(plan.commits, [0, 4]);
		let trees: Vec<usize> = (1..6).map(|join| plan.joined(join)).collect();
		assert_eq!(trees, [0, 0, 0, 0, 1]);
		// With nothing to fold, there is the one tree, of single
		// entries.
		let plan = small(3, 2, 4, 8).plan();
		assert_eq!((plan.rounds, plan.commits.clone()), (0, vec![0]));
		assert_eq!((plan.leaf_log(0), plan.height(0)), (0, 5));
	}

	#[test]
	fn commit_opens() {
		// Polynomials of every size, cut every way.
		let mut seed = 0;
		for variables in 0..9 {
			for (log_rate, arity, last) in [(1, 1, 0), (2, 2, 1), (1, 3, 2), (2, 4, 3), (3, 4, 8)] {
				seed += 1;
				let case = Case::new(small(variables, log_rate, arity, last), seed);
				let (opening, prover) = case.open();
				assert!(case.holds(&opening), "{:?}", case.params);
				assert_eq!(opening.rounds.len(), variables.saturating_sub(last));
				assert_eq!(opening.last.len(), 1 << variables.min(last));
				assert!(opening.nonces.is_empty() && opening.joined.is_empty());
				// Whoever checks takes the same steps.
				let mut verifier = Transcript::new(b"opening");
				verifier.absorb_elements(&[case.value]);
				let root = case.committed.root();
				let (point, value) = (&case.point, case.value);
				assert!(verify(
					&case.params,
					&root,
					None,
					point,
					value,
					&opening,
					&mut verifier
				));
				assert_eq!(verifier, prover);
				// And it is of that value and no other.
				assert!(!case.takes(&opening, case.value + F::ONE, None));
			}
		}
	}

	#[test]
	fn commit_made_entries() {
		// A leaf of a tree after the first is sent without the entry
		// that a leaf of the tree before is folded to: one entry fewer
		// for each of those leaves.
		for params in [small(9, 1, 3, 2), small(9, 2, 2, 1).joined_by(5)] {
			let case = Case::new(params, 3);
			let (opening, _) = case.open();
			assert!(case.holds(&opening));
			// How many leaves a tree had opened is how many entries the
			// next word had made: counted here from what was sent.
			let plan = params.plan();
			let first = opening.leaves[0].len() >> plan.leaf_log(0);
			let mut before = first;
			let trees = opening.leaves.iter().enumerate();
			for (tree, sent) in trees.take(plan.commits.len()).skip(1) {
				let leaf = 1usize << plan.leaf_log(tree);
				let sent = sent.len();
				// Some number of leaves, less the entries made.
				let leaves = (sent + before).div_ceil(leaf);
				assert_eq!(leaves * leaf, sent + before, "tree {}", tree);
				assert!(leaves <= before);
				before = leaves;
			}
		}
	}

	#[test]
	fn commit_joins() {
		// A second polynomial of every size that can join.
		let mut seed = 100;
		for (variables, arity, last) in [(6, 2, 1), (8, 4, 2), (9, 3, 0), (7, 1, 3)] {
			for join in 1..variables - last {
				seed += 1;
				let params = small(variables, 1, arity, last).joined_by(variables - join);
				let case = Case::new(params, seed);
				let (opening, _) = case.open();
				assert!(case.holds(&opening), "{:?}", params);
				assert!(!opening.joined.is_empty());
				// Neither value can be another.
				let (value, joined) = (case.value, case.joined.unwrap());
				assert!(!case.takes(&opening, value + F::ONE, Some(joined)));
				assert!(!case.takes(&opening, value, Some(joined + F::ONE)));
				// Nor the two be off in ways that an honest sum would
				// hide: the challenge is drawn after both are said.
				assert!(!case.takes(&opening, value + F::ONE, Some(joined + F::ONE)));
			}
		}
	}

	#[test]
	fn commit_work() {
		// With work asked for every challenge.
		let mut params = small(7, 2, 2, 2).joined_by(4);
		params.round_bits = 123;
		params.query_bits = 6;
		let case = Case::new(params, 7);
		let (opening, _) = case.open();
		assert!(case.holds(&opening));
		// A number for each round whose word is long enough to want
		// one, for the joining, and for the queries.
		let charged = |round: usize| params.charge(9 - round) > 0;
		let rounds = (0..5).filter(|round| charged(*round)).count();
		assert_eq!((rounds, charged(3)), (5, true));
		assert_eq!(opening.nonces.len(), rounds + 2);
		// No number can be another, be left out, or be one too many.
		for at in 0..opening.nonces.len() {
			let mut altered = opening.clone();
			altered.nonces[at] ^= 1 << 40;
			assert!(!case.holds(&altered), "nonce {}", at);
			let mut without = opening.clone();
			without.nonces.remove(at);
			assert!(!case.holds(&without), "nonce {}", at);
		}
		let mut more = opening.clone();
		more.nonces.push(0);
		assert!(!case.holds(&more));
	}

	#[test]
	fn commit_altered() {
		// Nothing of an opening can be other than it is.
		for params in [small(8, 1, 3, 2), small(8, 2, 2, 1).joined_by(5)] {
			let case = Case::new(params, 9);
			let (opening, _) = case.open();
			assert!(case.holds(&opening));
			let refused = |what: &str, alter: &dyn Fn(&mut Opening)| {
				let mut altered = opening.clone();
				alter(&mut altered);
				assert!(!case.holds(&altered), "{} of {:?}", what, params);
			};
			for at in 0..opening.rounds.len() {
				refused("a round", &|o| o.rounds[at] += F::ONE);
			}
			for at in 0..opening.roots.len() {
				refused("a root", &|o| o.roots[at][0] ^= 1);
			}
			for at in 0..opening.last.len() {
				refused("a value sent", &|o| o.last[at] += F::ONE);
			}
			for tree in 0..opening.leaves.len() {
				for at in 0..opening.leaves[tree].len() {
					refused("an entry", &|o| o.leaves[tree][at] += F::ONE);
				}
				for at in 0..opening.paths[tree].len() {
					refused("a hash", &|o| o.paths[tree][at][3] ^= 4);
				}
			}
			for at in 0..opening.joined.len() {
				refused("an entry that joins", &|o| o.joined[at] += F::ONE);
			}
			for at in 0..opening.joined_path.len() {
				refused("a hash that joins", &|o| o.joined_path[at][0] ^= 1);
			}
			// Nor can it be for another point, or another commitment.
			let mut other = Case::new(params, 9);
			other.point[3] += F::ONE;
			assert!(!other.holds(&opening));
			let other = Case::new(params, 10);
			assert!(!other.takes(&opening, case.value, case.joined));
		}
	}

	#[test]
	fn commit_shapes() {
		// An opening that is not of the shape that the parameters make
		// it is refused, and not otherwise objected to.
		for params in [small(8, 1, 3, 2), small(8, 1, 2, 1).joined_by(4)] {
			let case = Case::new(params, 11);
			let (opening, _) = case.open();
			let refused = |what: &str, alter: &dyn Fn(&mut Opening)| {
				let mut altered = opening.clone();
				alter(&mut altered);
				assert!(!case.holds(&altered), "{} of {:?}", what, params);
			};
			refused("no rounds", &|o| o.rounds.clear());
			refused("a round fewer", &|o| {
				o.rounds.pop();
			});
			refused("a round more", &|o| o.rounds.push(F::ONE));
			refused("a root fewer", &|o| {
				o.roots.pop();
			});
			refused("a root more", &|o| o.roots.push([0; 32]));
			refused("fewer values", &|o| o.last.truncate(1));
			refused("more values", &|o| o.last.extend([F::ONE; 4]));
			refused("no values", &|o| o.last.clear());
			refused("a tree fewer", &|o| {
				o.leaves.pop();
			});
			refused("a tree more", &|o| o.leaves.push(Vec::new()));
			refused("paths fewer", &|o| {
				o.paths.pop();
			});
			refused("paths more", &|o| o.paths.push(Vec::new()));
			refused("an entry fewer", &|o| {
				o.leaves[0].pop();
			});
			refused("a leaf more", &|o| o.leaves[1].extend([F::ONE; 8]));
			refused("no leaves", &|o| o.leaves[0].clear());
			refused("a hash fewer", &|o| {
				o.paths[0].pop();
			});
			refused("a hash more", &|o| o.paths[1].push([0; 32]));
			match params.join {
				Some(_) => {
					refused("no entries that join", &|o| o.joined.clear());
					refused("an entry that joins more", &|o| o.joined.push(F::ONE));
					refused("a hash that joins fewer", &|o| {
						o.joined_path.pop();
					});
				}
				None => {
					refused("an entry that joins", &|o| o.joined.push(F::ONE));
					refused("a hash that joins", &|o| o.joined_path.push([0; 32]));
				}
			}
			refused("nothing", &|o| *o = Opening::default());
		}
	}

	#[test]
	fn commit_not_a_codeword() {
		// A word that is far from every codeword is found out, however
		// its maker goes on from it: here it opens the word as if it
		// were what it should be.
		let mut params = small(8, 2, 2, 2);
		params.queries = 40;
		let mut case = Case::new(params, 12);
		let mut word = case.committed.word.clone();
		for entry in word.iter_mut().step_by(2) {
			*entry += F::ONE;
		}
		let tree = Tree::new(&word, 4);
		case.committed = Committed {
			values: case.committed.values.clone(),
			word,
			tree,
		};
		let (opening, _) = case.open();
		assert!(!case.holds(&opening));

		// One that is a codeword of another polynomial is opened as
		// that polynomial's, and at the point it is another value.
		let other = Case::new(params, 13);
		case.committed = Committed {
			values: case.committed.values.clone(),
			word: other.committed.word.clone(),
			tree: Tree::new(&other.committed.word, 4),
		};
		let (opening, _) = case.open();
		assert!(!case.holds(&opening));
	}

	#[test]
	fn commit_joiner_code() {
		// What joins is a codeword of the code that the first word is
		// in when it has been folded as often as it then has: so their
		// sum is one, of the sum of the polynomials.
		let params = small(6, 1, 2, 1).joined_by(4);
		let case = Case::new(params, 14);
		let code = Code::new(7);
		let mut word = case.committed.word.clone();
		let mut values = case.committed.values.clone();
		for (round, r) in elements(15, 2).into_iter().enumerate() {
			code.fold(&mut word, round, r);
			crate::multilinear::fold(&mut values, r);
		}
		let joiner = case.joiner.as_ref().unwrap();
		assert_eq!(joiner.word.len(), word.len());
		let theta = F(77);
		let add = |a: &[F], b: &[F]| -> Vec<F> {
			a.iter().zip(b).map(|(a, b)| *a + theta * *b).collect()
		};
		let sum = add(&word, &joiner.word);
		assert_eq!(sum, code.encode_from(&add(&values, &joiner.values), 2));
		// It is committed to an entry to a leaf.
		assert_eq!(joiner.root(), Tree::new(&joiner.word, 1).root());
	}

	#[test]
	fn commit_shaped() {
		// What stands in an opening's place has an opening's shape, in
		// all that the parameters fix.
		let mut worked = small(8, 2, 2, 1).joined_by(5);
		worked.round_bits = 123;
		worked.query_bits = 6;
		for params in [
			small(8, 1, 3, 2),
			small(3, 2, 4, 8),
			small(8, 2, 2, 1).joined_by(4),
			worked,
		] {
			let (opening, _) = Case::new(params, 21).open();
			let shaped = Opening::shaped(&params);
			assert_eq!(shaped.rounds.len(), opening.rounds.len(), "{:?}", params);
			assert_eq!(shaped.nonces.len(), opening.nonces.len(), "{:?}", params);
			assert_eq!(shaped.roots.len(), opening.roots.len());
			assert_eq!(shaped.last.len(), opening.last.len());
			assert!(shaped.leaves.is_empty() && shaped.paths.is_empty());
		}
	}

	#[test]
	fn commit_size() {
		// What an opening comes to in bytes.
		let opening = Opening {
			rounds: vec![F::ONE; 3],
			nonces: vec![0; 2],
			roots: vec![[0; 32]; 1],
			last: vec![F::ONE; 4],
			leaves: vec![vec![F::ONE; 8], vec![F::ONE; 2]],
			paths: vec![vec![[0; 32]; 5], vec![]],
			joined: vec![F::ONE; 2],
			joined_path: vec![[0; 32]; 3],
		};
		assert_eq!(opening.size(), 16 * 19 + 8 * 2 + 32 * 9);
		assert_eq!(Opening::default().size(), 0);
	}

	#[test]
	#[should_panic(expected = "no such rate")]
	fn commit_no_rate() {
		Params::proven(8, 9, 124);
	}

	#[test]
	#[should_panic(expected = "more than the field has")]
	fn commit_no_level() {
		Params::proven(8, 2, 128);
	}

	#[test]
	#[should_panic(expected = "one that is no smaller")]
	fn commit_join_no_smaller() {
		small(4, 1, 2, 1).joined_by(4);
	}

	#[test]
	#[should_panic(expected = "nowhere for one to join")]
	fn commit_join_nowhere() {
		small(4, 1, 2, 3).joined_by(3).plan();
	}

	#[test]
	#[should_panic(expected = "nowhere for one to join")]
	fn commit_joiner_none() {
		commit_joiner(&small(4, 1, 2, 1), vec![F::ONE; 4]);
	}

	#[test]
	#[should_panic(expected = "a word too long")]
	fn commit_too_long() {
		small(62, 2, 2, 1).plan();
	}

	#[test]
	#[should_panic(expected = "a code that adds nothing")]
	fn commit_rate_none() {
		small(4, 0, 2, 1).plan();
	}

	#[test]
	#[should_panic(expected = "no such leaves")]
	fn commit_arity() {
		small(4, 1, 7, 1).plan();
	}

	#[test]
	#[should_panic(expected = "no queries")]
	fn commit_no_queries() {
		let mut params = small(4, 1, 2, 1);
		params.queries = 0;
		params.plan();
	}

	#[test]
	#[should_panic(expected = "more work than can be asked")]
	fn commit_query_bits() {
		let mut params = small(4, 1, 2, 1);
		params.query_bits = 65;
		params.plan();
	}

	#[test]
	#[should_panic(expected = "values of another length")]
	fn commit_values() {
		commit(&small(4, 1, 2, 1), vec![F::ONE; 8]);
	}

	#[test]
	#[should_panic(expected = "values of another length")]
	fn commit_joiner_values() {
		commit_joiner(&small(4, 1, 2, 1).joined_by(2), vec![F::ONE; 8]);
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn commit_open_point() {
		let case = Case::new(small(4, 1, 2, 1), 1);
		let mut transcript = Transcript::new(b"opening");
		open(
			&case.params,
			&case.committed,
			None,
			&case.point[1..],
			&mut transcript,
		);
	}

	#[test]
	#[should_panic(expected = "one to join, or none")]
	fn commit_open_joiner() {
		let case = Case::new(small(4, 1, 2, 1), 1);
		let joiner = Some(&case.committed);
		let mut transcript = Transcript::new(b"opening");
		open(
			&case.params,
			&case.committed,
			joiner,
			&case.point,
			&mut transcript,
		);
	}

	#[test]
	#[should_panic(expected = "a point of another length")]
	fn commit_verify_point() {
		let case = Case::new(small(4, 1, 2, 1), 1);
		let (root, opening) = (case.committed.root(), Opening::default());
		let mut transcript = Transcript::new(b"opening");
		verify(
			&case.params,
			&root,
			None,
			&[],
			case.value,
			&opening,
			&mut transcript,
		);
	}

	#[test]
	#[should_panic(expected = "one to join, or none")]
	fn commit_verify_joiner() {
		let case = Case::new(small(4, 1, 2, 1), 1);
		let (root, opening) = (case.committed.root(), Opening::default());
		let joiner = Some((&root, F::ONE));
		let mut transcript = Transcript::new(b"opening");
		verify(
			&case.params,
			&root,
			joiner,
			&case.point,
			case.value,
			&opening,
			&mut transcript,
		);
	}
}
