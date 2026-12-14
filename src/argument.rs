//! The argument: the proof that the rows of a table satisfy its
//! circuit, every one of them. It brings all that a circuit says, of
//! all the rows, down to one opening of a commitment to the rows.
//!
//! # What is committed to
//!
//! The rows' words, four words to an element of the field, as the
//! values of a polynomial ([`pack`], [`crate::commit`]). The bits of
//! those elements are then the values of a polynomial too, of seven
//! more variables: and it is of the bits that a circuit speaks. A bit
//! is known by which bit of its word it is (five variables, the
//! lowest), which word of its row (the next), and which row (the
//! highest).
//!
//! A circuit's program, if it has one, is committed to the same way,
//! once, by whoever makes the circuit: the proof is against its root.
//!
//! # The steps
//!
//! 1. **The constraints**: `a & b = c`, for every bit of every
//!    constraint of every row. With a bit as zero or one, that is
//!    `a b + c = 0`. At a point `tau` drawn at random, the sum of that
//!    over them all, each under the weight of `tau`, is claimed to be
//!    nothing: which it is for every `tau` only if each is. A sumcheck
//!    ([`crate::sumcheck`]) leaves the three sides at a point, which
//!    the prover sends.
//! 2. **The multiplications**: `x y + z = 0` in the field, for every
//!    multiplication of every row, the same way.
//! 3. **The bus**: each list that a row sends or receives is made one
//!    element by two challenges ([`crate::weights::fingerprint`]). All
//!    that is sent, multiplied together, must be all that is received,
//!    which grand products show ([`crate::product`]): for lists that
//!    are not the same lists as often, the products agree for few
//!    challenges. A row sends as many lists as it receives, some of
//!    them all zeros, which are the same element either way and
//!    cancel. What a table sends of its public values, once and by no
//!    row, is multiplied in by whoever checks, who has those values.
//! 4. **To the rows.** Each of those left a value at a point: of a
//!    side of the constraints, of the multiplications, of what is sent
//!    or received. Each such value is a sum over the rows, under the
//!    weights of the rows' part of its point, of the bits of each row
//!    under weights that the circuit gives ([`crate::weights`]): with
//!    the bits of the row before under others, and those of the
//!    program. A challenge for each makes the claims one, and a
//!    sumcheck over the rows brings them to one point of the rows,
//!    `zeta`.
//! 5. **To the bits of a row.** What is left is sums over the bits of
//!    a row, of the rows' polynomial at `zeta`: a sumcheck over those
//!    bits brings them to a point, and to one value of the bits'
//!    polynomial there. The same for the program.
//! 6. **To the elements**: ring switching ([`crate::switch`]) turns a
//!    value of the bits' polynomial into a sum over the elements that
//!    were committed to, under weights that whoever checks can work
//!    out at any point.
//! 7. **To a point, and the opening**: a last sumcheck brings that sum
//!    to the elements' polynomial at one point, and the program's at
//!    the same point; and the commitment is opened there, with the
//!    program's joining it ([`crate::commit`]).
//!
//! # The row before
//!
//! A circuit may read the row before, the last being before the first.
//! A sum over the rows of what each reads of the row before it, under
//! the weights of a point, is a sum of what each row holds under the
//! weights of the row after it: the same weights, each moved to the
//! row before. Those are a polynomial of the rows as well, and what it
//! is at a point is worked out from the two points ([`next_at`]).
//!
//! # Several tables
//!
//! A proof is of one table or of several, each with a circuit of its
//! own and rows of its own number: a table whose rows hash, say, and a
//! narrower one whose rows multiply. Steps 1 to 6 are each table's
//! own, on the one transcript. Two things they share:
//!
//! - **The bus.** Its challenges are drawn once, and what is checked
//!   is that all that is sent, by all the tables, is all that they
//!   receive: no table has to balance by itself. So what one table
//!   makes, another has. In each table as many lists are sent as are
//!   received, lists of zeros among them, so over all the tables those
//!   cancel as they do in one.
//! - **The commitment.** The tables' rows are one polynomial, each
//!   table's in a part of its own, the largest first: a part is the
//!   corners where the highest variables are some bits. The programs
//!   are another the same way. So the sums that ring switching leaves
//!   are each over a part: a challenge for each makes them one sum
//!   over the whole, under weights that are each table's in its part
//!   and nothing elsewhere, and step 7 is done once.
//!
//! # What whoever checks does
//!
//! It makes the same weights from the circuit that the prover does
//! and, as it stands, in full: which costs as much as the circuit is
//! long. A verifier that is itself a circuit reads the circuit term by
//! term at one point instead, which comes to the same value.

use crate::alg::{self, Alg, Field, Script};
use crate::circuit::{Circuit, Source, Sum as Elements, Table};
use crate::commit::{self, Committed, Opening, Opens, Params, drawn};
use crate::field::F;
use crate::hash::Digest;
use crate::multilinear::{eq_table, evaluate};
use crate::par;
use crate::product;
use crate::sumcheck::{self, Round, Sum};
use crate::switch::{self, BITS, LOG_BITS};
use crate::transcript::Transcript;
use crate::weights::{
	FACTORS, Form, SIDES, WORD, Weights, fingerprint, fingerprint_of, log_of, of_bus,
	of_constraints, of_muls, over,
};
use std::time::{Duration, Instant};

/// How many variables say which bit of a word a bit is.
const LOG_WORD: usize = 5;
/// How many words there are to an element, as a power of two.
const LOG_PACK: usize = LOG_BITS - LOG_WORD;

/// The elements that `words` are committed to as: four words to each,
/// the first the lowest 32 bits.
pub fn pack(words: &[u32]) -> Vec<F> {
	let whole = |at: usize| {
		let four = words[at << LOG_PACK..(at + 1) << LOG_PACK].iter().rev();
		F(four.fold(0, |whole, word| whole << 32 | u128::from(*word)))
	};
	par::made(words.len() >> LOG_PACK, 1 << 14, whole)
}

/// What is sent for a check that some things are nothing everywhere:
/// the rounds of its sumcheck, and the three sides at the point that
/// those leave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zero {
	pub rounds: Vec<Round>,
	pub ends: [F; 3],
}

/// One table's part of a proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Part {
	/// The constraints, if the circuit has any.
	pub constraints: Option<Zero>,
	/// The multiplications, if it has any.
	pub muls: Option<Zero>,
	/// The bus, if it sends or receives.
	pub bus: Option<product::Proof>,
	/// The sumcheck over the rows, and what it leaves: for each check,
	/// the sums over a row's bits, the row before's and the program's,
	/// at the point of the rows.
	pub row_rounds: Vec<Round>,
	pub row_ends: Vec<F>,
	/// The sumcheck over the bits of a row, and the bits' polynomial at
	/// the point that it leaves.
	pub bit_rounds: Vec<Round>,
	pub bit_end: F,
	/// The same for the program, if there is one.
	pub program_rounds: Vec<Round>,
	pub program_end: F,
	/// The 128 sums of ring switching, for the rows and for the
	/// program.
	pub sums: Vec<F>,
	pub program_sums: Vec<F>,
}

/// The proof that some tables satisfy their circuits, and that what
/// they send on the bus is what they receive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof {
	/// The commitment to the rows of all the tables.
	pub root: Digest,
	/// The numbers found for the challenges that are worked for, in the
	/// order that they are drawn.
	pub nonces: Vec<u64>,
	/// Each table's part, in the tables' order.
	pub parts: Vec<Part>,
	/// The sumcheck that brings the sum over the elements to a point,
	/// and the polynomials there: the rows', and the programs'.
	pub point_rounds: Vec<Round>,
	pub values: Vec<F>,
	/// The opening of the commitment at that point.
	pub opening: Opening,
}

impl Proof {
	/// A proof of the shape that one of the tables `stated` has, made
	/// with `template`, with nothing in it: what stands in a proof's
	/// place where only its shape is wanted, as it is to make the
	/// programs of the tables that check such a proof
	/// ([`crate::recursion`]).
	pub fn shaped(template: &Params, stated: &[Stated]) -> Self {
		let plan = Plan::new(template, stated);
		let zero = |variables: usize| Zero {
			rounds: vec![[F::ZERO; 2]; variables],
			ends: [F::ZERO; 3],
		};
		let part = |(table, shape): (&Stated, &Shape)| {
			let circuit = table.circuit;
			let constrained = !circuit.constraints.is_empty();
			let multiplied = !circuit.muls.is_empty();
			let bussed = shape.longest > 0;
			let checks = usize::from(constrained) + usize::from(multiplied) + usize::from(bussed);
			let per = if shape.program.is_some() { 3 } else { 2 };
			let program = shape.program.map_or(0, |cols| LOG_WORD + cols);
			Part {
				constraints: constrained.then(|| zero(LOG_WORD + shape.constraints + shape.rows)),
				muls: multiplied.then(|| zero(shape.muls + shape.rows)),
				bus: bussed.then(|| product::Proof::shaped(shape.slots + shape.rows, 2)),
				row_rounds: vec![[F::ZERO; 2]; if checks > 0 { shape.rows } else { 0 }],
				row_ends: vec![F::ZERO; per * checks],
				bit_rounds: vec![[F::ZERO; 2]; LOG_WORD + shape.cols],
				bit_end: F::ZERO,
				program_rounds: vec![[F::ZERO; 2]; program],
				program_end: F::ZERO,
				sums: vec![F::ZERO; BITS],
				program_sums: vec![F::ZERO; shape.program.map_or(0, |_| BITS)],
			}
		};
		let bussed = plan.shapes.iter().any(|shape| shape.longest > 0);
		let nonces =
			usize::from(bussed && plan.bus_bits() > 0) + usize::from(template.charge(LOG_BITS) > 0);
		Self {
			root: [0; 32],
			nonces: vec![0; nonces],
			parts: stated.iter().zip(&plan.shapes).map(part).collect(),
			point_rounds: vec![[F::ZERO; 2]; plan.rows.variables],
			values: vec![F::ZERO; 1 + plan.params.join.iter().len()],
			opening: Opening::shaped(&plan.params),
		}
	}
}

/// What a proof says of a table, without its rows: its circuit, how
/// many rows it has, as a power of two, and its public values.
#[derive(Clone, Copy)]
pub struct Stated<'a> {
	pub circuit: &'a Circuit,
	pub rows: usize,
	pub public: &'a [u32],
}

impl<'a> Stated<'a> {
	/// What is said of the table `table`.
	pub fn of(table: &Table<'a>) -> Self {
		let rows = table.rows();
		assert!(rows.is_power_of_two(), "rows that are no power of two");
		Self {
			circuit: table.circuit,
			rows: log_of(rows),
			public: table.public,
		}
	}
}

/// The sizes of a table, as powers of two: what every step goes by.
struct Shape {
	rows: usize,
	cols: usize,
	constraints: usize,
	muls: usize,
	/// How many lists a row sends, and receives: the more of the two.
	slots: usize,
	/// The most elements that a list has.
	longest: usize,
	/// The words of the program for a row, if there is a program.
	program: Option<usize>,
}

impl Shape {
	/// The sizes of the table that `stated` is of.
	fn new(stated: &Stated) -> Self {
		let circuit = stated.circuit;
		assert!(
			circuit.log_cols >= LOG_PACK,
			"a row of less than an element"
		);
		assert!(
			stated.public.len() == circuit.public_words,
			"not the public values"
		);
		let program = (circuit.program_cols > 0).then(|| {
			let cols = circuit.program_cols;
			assert!(
				cols.is_power_of_two() && cols >= 1 << LOG_PACK,
				"no such program"
			);
			log_of(cols)
		});
		let lists = circuit.sends.iter().chain(&circuit.receives);
		let lists = lists.chain(&circuit.public_sends);
		let rows_say = !circuit.sends.is_empty() || !circuit.receives.is_empty();
		assert!(
			rows_say || circuit.public_sends.is_empty(),
			"public values sent to no row"
		);
		Self {
			rows: stated.rows,
			cols: circuit.log_cols,
			constraints: log_of(circuit.constraints.len()),
			muls: log_of(circuit.muls.len()),
			slots: log_of(circuit.sends.len().max(circuit.receives.len())),
			longest: lists.map(|list| list.len()).max().unwrap_or(0),
			program,
		}
	}

	/// How many variables the polynomial of the table's rows has.
	fn variables(&self) -> usize {
		self.cols - LOG_PACK + self.rows
	}

	/// How many the polynomial of its program has, if it has one.
	fn program_variables(&self) -> Option<usize> {
		self.program.map(|cols| cols - LOG_PACK + self.rows)
	}

	/// How many elements the table puts on the bus, sent and received,
	/// lists of zeros among them.
	fn traffic(&self) -> usize {
		(2 * self.longest) << (self.slots + self.rows)
	}
}

/// Where each of some polynomials lies in the one polynomial that they
/// are committed to as.
struct Layout {
	/// For each, the corner that its part begins at: or nothing, if it
	/// is not there.
	at: Vec<Option<usize>>,
	/// How many variables the one polynomial has.
	variables: usize,
}

impl Layout {
	/// The layout of polynomials of the variables `each`, in one of
	/// `least` variables or more. The largest is first, so that each
	/// part begins at a multiple of its own length.
	fn new(each: &[Option<usize>], least: usize) -> Self {
		let mut order: Vec<usize> = (0..each.len()).filter(|i| each[*i].is_some()).collect();
		order.sort_by_key(|i| std::cmp::Reverse(each[*i]));
		let mut at = vec![None; each.len()];
		let mut next = 0;
		for i in order {
			at[i] = Some(next);
			next += 1usize << each[i].unwrap_or(0);
		}
		Self {
			at,
			variables: log_of(next).max(least),
		}
	}

	/// The polynomial of them all, when `each` gives the values of
	/// each that is there: nothing where no part is.
	fn whole(&self, each: impl Iterator<Item = Vec<F>>) -> Vec<F> {
		let mut whole = vec![F::ZERO; 1 << self.variables];
		for (at, part) in self.at.iter().flatten().zip(each) {
			whole[*at..*at + part.len()].copy_from_slice(&part);
		}
		whole
	}
}

/// How much of the point `r` is in the part of `variables` variables
/// that begins at the corner `at`: one at its corners, and nothing at
/// the others.
fn part_at<A: Alg>(alg: &mut A, at: usize, variables: usize, r: &[A::V]) -> A::V {
	let mut product = alg.one();
	for (bit, r) in r[variables..].iter().enumerate() {
		let here = match at >> (variables + bit) & 1 {
			1 => r.clone(),
			_ => {
				let one = alg.one();
				alg.add(&one, r)
			}
		};
		product = alg.mul(&product, &here);
	}
	product
}

/// All the sizes of a proof: each table's, where each lies in the
/// commitment, and how the commitment is made.
struct Plan {
	shapes: Vec<Shape>,
	rows: Layout,
	programs: Layout,
	params: Params,
}

impl Plan {
	/// The sizes of a proof of the tables `stated`, with a commitment
	/// made as `template` says: it says all but the sizes.
	fn new(template: &Params, stated: &[Stated]) -> Self {
		assert!(!stated.is_empty(), "no table to prove");
		let shapes: Vec<Shape> = stated.iter().map(Shape::new).collect();
		let each: Vec<Option<usize>> = shapes.iter().map(|shape| Some(shape.variables())).collect();
		let rows = Layout::new(&each, 0);
		// The programs' polynomial joins the opening, and so is of
		// more variables than are left when the opening sends what
		// remains: it is filled out with nothing to that.
		let each: Vec<Option<usize>> = shapes.iter().map(Shape::program_variables).collect();
		let programs = Layout::new(&each, template.last + 1);
		let any = each.iter().any(Option::is_some);
		let params = Params {
			variables: rows.variables,
			join: any.then(|| rows.variables.saturating_sub(programs.variables)),
			..*template
		};
		Self {
			shapes,
			rows,
			programs,
			params,
		}
	}

	/// How many bits the bus's challenges are to be worked for: they
	/// may let lists that differ by, once for each element that is on
	/// the bus.
	fn bus_bits(&self) -> u32 {
		let traffic: usize = self.shapes.iter().map(Shape::traffic).sum();
		self.params.charge(log_of(traffic))
	}
}

/// Commits to the programs of `tables`, for proofs of tables of their
/// circuits and numbers of rows, in this order, made with `template`:
/// to be done once for those.
pub fn commit_programs(template: &Params, tables: &[Table]) -> Committed {
	let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
	let with = tables.iter().filter(|table| table.circuit.program_cols > 0);
	let programs: Vec<&[u32]> = with.map(|table| table.program).collect();
	commit_programs_of(template, &stated, &programs)
}

/// The same, for whoever has not the tables' rows: `stated` says what
/// the tables are, and `programs` are the programs of those that have
/// one, in their order.
pub fn commit_programs_of(template: &Params, stated: &[Stated], programs: &[&[u32]]) -> Committed {
	let plan = Plan::new(template, stated);
	assert!(plan.params.join.is_some(), "no program to commit to");
	let whole = plan
		.programs
		.whole(programs.iter().map(|program| pack(program)));
	commit::commit_joiner(&plan.params, whole)
}

/// A value that a check left: that a sum over the rows' bits, under
/// `weights` and the weights of the rows at `at`, comes to `value`.
struct Claim {
	weights: Weights,
	at: Vec<F>,
	value: F,
}

/// The claims that a check left, made one: the same, under the
/// challenges that made them one, with what is the same on every row
/// taken off.
struct Group {
	weights: Weights,
	at: Vec<F>,
}

/// What the constraints' check leaves: the three sides, `ends`, at the
/// point whose parts are `bit`, `which` and `row`.
fn constraint_claims(
	circuit: &Circuit,
	ends: &[F; 3],
	bit: &[F],
	which: &[F],
	row: &[F],
) -> Vec<Claim> {
	let (bits, each) = (eq_table(bit), eq_table(which));
	let mut claims = Vec::with_capacity(3);
	for (side, value) in SIDES.into_iter().zip(ends) {
		claims.push(Claim {
			weights: of_constraints(circuit, side, &each, &bits),
			at: row.to_vec(),
			value: *value,
		});
	}
	claims
}

/// What the multiplications' check leaves: the three sides, `ends`, at
/// the point whose parts are `which` and `row`.
fn mul_claims(circuit: &Circuit, ends: &[F; 3], which: &[F], row: &[F]) -> Vec<Claim> {
	let each = eq_table(which);
	let mut claims = Vec::with_capacity(3);
	for (side, value) in FACTORS.into_iter().zip(ends) {
		claims.push(Claim {
			weights: of_muls(circuit, side, &each),
			at: row.to_vec(),
			value: *value,
		});
	}
	claims
}

/// What the bus's check leaves: all that is sent and all that is
/// received, `values`, at the point whose parts are `which` and `row`.
fn bus_claims(
	circuit: &Circuit,
	values: &[F],
	which: &[F],
	row: &[F],
	gamma: F,
	alpha: F,
) -> Vec<Claim> {
	let each = eq_table(which);
	let mut claims = Vec::with_capacity(2);
	for (lists, value) in [&circuit.sends, &circuit.receives].into_iter().zip(values) {
		claims.push(Claim {
			weights: of_bus(circuit, lists, &each, gamma, alpha),
			at: row.to_vec(),
			value: *value,
		});
	}
	claims
}

/// Makes the claims of each check one, each claim under its own
/// challenge: the first under one. With the groups is what all the
/// claims then come to, less what whoever checks can work out without
/// the rows.
fn grouped(
	circuit: &Circuit,
	public: &[u32],
	checks: Vec<Vec<Claim>>,
	transcript: &mut Transcript,
) -> (Vec<Group>, F) {
	let mut total = F::ZERO;
	let mut first = true;
	let mut groups = Vec::with_capacity(checks.len());
	for claims in checks {
		let mut weights = Weights::none(circuit);
		for claim in &claims {
			let scale = if first {
				F::ONE
			} else {
				transcript.challenge()
			};
			first = false;
			weights.add(&claim.weights, scale);
			total += scale * (claim.value + claim.weights.fixed(public));
		}
		let at = claims.into_iter().next().map(|claim| claim.at);
		groups.push(Group {
			weights,
			at: at.unwrap_or_default(),
		});
	}
	(groups, total)
}

/// The weights of the rows' part of the point `at`, each moved to the
/// row before: the weight that a row has when it is read as the row
/// before another.
fn next_table(at: &[F]) -> Vec<F> {
	let mut table = eq_table(at);
	table.rotate_left(1);
	table
}

/// That polynomial at the point `zeta`: the sum, over the rows, of the
/// weight of `zeta` at a row and the weight of `at` at the row after
/// it.
pub fn next_at<A: Alg>(alg: &mut A, at: &[A::V], zeta: &[A::V]) -> A::V {
	// A row whose lowest `k` bits are ones and the next a zero is
	// followed by the row with those bits zeros and that one a one,
	// and the rest the same. And the last row, all ones, by the first.
	let one = alg.one();
	let mut sum = alg.zero();
	// What the bits below `k` come to: ones in the row, zeros after.
	let mut below = alg.one();
	for k in 0..at.len() {
		let not_zeta = alg.add(&one, &zeta[k]);
		let here = alg.mul(&not_zeta, &at[k]);
		let above = alg::eq(alg, &at[k + 1..], &zeta[k + 1..]);
		let term = alg.mul(&below, &here);
		sum = alg.add_mul(&sum, &term, &above);
		let not_at = alg.add(&one, &at[k]);
		let ones = alg.mul(&zeta[k], &not_at);
		below = alg.mul(&below, &ones);
	}
	alg.add(&sum, &below)
}

/// For each row, the sum over its bits under `weights`, where a row is
/// `cols` words of `words`.
fn rows_under(weights: &[F], words: &[u32], cols: usize) -> Vec<F> {
	let of = |row: usize| {
		let each = words[cols * row..cols * (row + 1)]
			.iter()
			.zip(weights.chunks_exact(WORD));
		each.fold(F::ZERO, |sum, (word, bits)| sum + over(bits, *word))
	};
	par::made(words.len() / cols, (1 << 12) / cols + 1, of)
}

/// The bits of the rows, as a polynomial of the rows, at the point of
/// the rows whose weights are `rows`: an element for each bit of a
/// row of `cols` words.
fn bits_at(rows: &[F], words: &[u32], cols: usize) -> Vec<F> {
	let parts = par::ranges(
		rows.len().min(words.len() / cols),
		(1 << 12) / cols + 1,
		|part| {
			let mut bits = vec![F::ZERO; WORD * cols];
			for row in part {
				let own = words[cols * row..cols * (row + 1)].iter();
				for (word, bits) in own.zip(bits.chunks_exact_mut(WORD)) {
					let mut left = *word;
					while left != 0 {
						bits[left.trailing_zeros() as usize] += rows[row];
						left &= left - 1;
					}
				}
			}
			bits
		},
	);
	let mut bits = vec![F::ZERO; WORD * cols];
	for part in parts {
		for (sum, more) in bits.iter_mut().zip(part) {
			*sum += more;
		}
	}
	bits
}

/// `count` challenges, of which the first is one: what several claims
/// are made one by.
fn scales(count: usize, transcript: &mut Transcript) -> Vec<F> {
	let rest = (1..count).map(|_| transcript.challenge());
	std::iter::once(F::ONE).take(count).chain(rest).collect()
}

/// A point of `variables` coordinates, each a challenge.
fn point(variables: usize, transcript: &mut Transcript) -> Vec<F> {
	(0..variables).map(|_| transcript.challenge()).collect()
}

/// The public values `public`, a word to an element: as they are
/// taken into a transcript.
fn as_elements(public: &[u32]) -> Vec<F> {
	public.iter().map(|word| F(u128::from(*word))).collect()
}

/// What begins every transcript of the argument: all that a proof is
/// of, and its commitment. What is given is each table's public
/// values, a value for each word, and the commitment as a root.
///
/// Not taken in: the circuits themselves, and the parameters of the
/// commitment. Neither is the prover's to choose. Whoever checks a
/// proof has both from the code, and from nothing that came with the
/// proof: the circuits of a leaf and of a node are made as the node
/// starts, and a program that a node checks is known by its name, the
/// root of its commitment, which is taken in. Were a circuit or a
/// parameter ever to come from whoever proves, it would have to be
/// taken in here first, or the challenges would not be held to it.
fn begin<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	stated: &[Stated],
	programs: Option<&S::Root>,
	root: &Digest,
) -> (Vec<Vec<A::V>>, S::Root) {
	// What is fixed for the kind of proof that this is comes first, and
	// all together: so that a transcript that is tables begins from
	// what that has come to, which is known beforehand.
	let mut sizes = (stated.len() as u64).to_le_bytes().to_vec();
	for table in stated {
		sizes.extend((table.rows as u64).to_le_bytes());
	}
	script.absorb(alg, &sizes);
	let mut public = Vec::with_capacity(stated.len());
	for table in stated {
		public.push(script.absorb_elements(alg, &as_elements(table.public)));
	}
	if let Some(root) = programs {
		script.absorb_root(alg, root);
	}
	let root = script.root(alg, root);
	(public, root)
}

/// The weights of the bits that the groups are of, made one sum for
/// the rows' bits and one for the program's, each group's part under a
/// challenge: and the challenges, those for the rows' bits (a group's
/// own and then the row before's) and those for the program's.
fn mixed(
	groups: &[Group],
	shape: &Shape,
	transcript: &mut Transcript,
) -> (Vec<F>, Vec<F>, Vec<F>, Vec<F>) {
	let of_rows = scales(2 * groups.len(), transcript);
	let of_program = scales(shape.program.map_or(0, |_| groups.len()), transcript);
	let mut rows = vec![F::ZERO; WORD << shape.cols];
	let mut program = vec![F::ZERO; shape.program.map_or(0, |cols| WORD << cols)];
	for (at, group) in groups.iter().enumerate() {
		let parts = [
			(&group.weights.row, of_rows[2 * at]),
			(&group.weights.before, of_rows[2 * at + 1]),
		];
		for (part, scale) in parts {
			for (weight, more) in rows.iter_mut().zip(part) {
				*weight += scale * *more;
			}
		}
		for (weight, more) in program.iter_mut().zip(&group.weights.program) {
			*weight += of_program[at] * *more;
		}
	}
	(rows, program, of_rows, of_program)
}

/// Where a table's claims were brought to: the point of the elements
/// of its rows, and of its program's, with the weights of each
/// element at those points as whoever proves has them.
#[derive(Default)]
struct Reduced {
	element: Vec<F>,
	weights: Vec<F>,
	program_element: Vec<F>,
	program_weights: Vec<F>,
}

/// Proves that `tables` satisfy their circuits, and that what they
/// send on the bus is what they receive, with a commitment made as
/// `template` says. `programs` is the commitment to their programs, if
/// any of their circuits has one ([`commit_programs`]). The rows are
/// not looked at for whether they do satisfy them: a proof of rows that
/// do not is made, and is refused.
pub fn prove(
	template: &Params,
	tables: &[Table],
	programs: Option<&Committed>,
	transcript: &mut Transcript,
) -> Proof {
	prove_timed(template, tables, programs, transcript, &mut Vec::new())
}

/// How long a part of a proof's making took: the part's name, and the
/// time.
pub type Timed = (&'static str, Duration);

/// [`prove`], with how long each part of it took put in `timed`, in
/// the order that they are done.
pub fn prove_timed(
	template: &Params,
	tables: &[Table],
	programs: Option<&Committed>,
	transcript: &mut Transcript,
	timed: &mut Vec<Timed>,
) -> Proof {
	let mut began = Instant::now();
	let mut done = |part: &'static str| {
		timed.push((part, began.elapsed()));
		began = Instant::now();
	};
	let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
	let plan = Plan::new(template, &stated);
	assert!(
		programs.is_some() == plan.params.join.is_some(),
		"a program, or none"
	);
	let packed = plan
		.rows
		.whole(tables.iter().map(|table| pack(table.words)));
	let committed = commit::commit(&plan.params, packed.clone());
	done("the commitment");
	let mut proof = Proof {
		root: committed.root(),
		parts: vec![Part::default(); tables.len()],
		..Proof::default()
	};
	let program_root = programs.map(|programs| programs.root());
	begin(
		&mut Field,
		transcript,
		&stated,
		program_root.as_ref(),
		&proof.root,
	);

	// Each table's constraints and multiplications.
	let mut checks: Vec<Vec<Vec<Claim>>> = Vec::with_capacity(tables.len());
	for ((table, shape), part) in tables.iter().zip(&plan.shapes).zip(&mut proof.parts) {
		checks.push(prove_checks(table, shape, part, transcript));
	}
	done("the constraints and the multiplications");

	// The bus, of them all.
	if plan.shapes.iter().any(|shape| shape.longest > 0) {
		let gamma = drawn(transcript, plan.bus_bits(), &mut proof.nonces);
		let alpha = transcript.challenge();
		let all = tables
			.iter()
			.zip(&plan.shapes)
			.zip(&mut proof.parts)
			.zip(&mut checks);
		for (((table, shape), part), checks) in all {
			if shape.longest > 0 {
				checks.push(prove_bus(table, shape, part, gamma, alpha, transcript));
			}
		}
	}
	done("the bus");

	// Each table's claims, down to the elements of its rows and of its
	// program.
	let mut reduced = Vec::with_capacity(tables.len());
	let all = tables
		.iter()
		.zip(&plan.shapes)
		.zip(&mut proof.parts)
		.zip(checks);
	for (((table, shape), part), checks) in all {
		reduced.push(prove_reduced(table, shape, checks, part, transcript));
	}
	done("to the elements");

	// One sum over the elements of them all: each table's part under a
	// challenge, which goes inside the map with its weights.
	let with_program = plan
		.shapes
		.iter()
		.filter(|shape| shape.program.is_some())
		.count();
	let thetas = scales(tables.len(), transcript);
	let program_thetas = point(with_program, transcript);
	let omega = drawn(transcript, template.charge(LOG_BITS), &mut proof.nonces);
	let each = reduced.iter().zip(&thetas);
	let under = plan
		.rows
		.whole(each.map(|(reduced, theta)| switch::weights(omega, *theta, &reduced.weights)));
	let mut sum = Sum::default();
	sum.products.push((F::ONE, packed, under));
	if let Some(join) = plan.params.join {
		let with = reduced
			.iter()
			.filter(|reduced| !reduced.program_weights.is_empty());
		let each = with.zip(&program_thetas);
		let weights =
			each.map(|(reduced, theta)| switch::weights(omega, *theta, &reduced.program_weights));
		let under = plan.programs.whole(weights);
		let with = tables.iter().filter(|table| table.circuit.program_cols > 0);
		let programs = plan.programs.whole(with.map(|table| pack(table.program)));
		// The programs have fewer variables: they are as a polynomial
		// of them all that does not go by the lowest, under weights
		// that are nothing but where the lowest are zeros.
		let wide = |at: usize| programs[at >> join];
		let only = |at: usize| match at & ((1 << join) - 1) {
			0 => under[at >> join],
			_ => F::ZERO,
		};
		let all = 1usize << plan.rows.variables;
		let (wide, only) = (par::made(all, 1 << 14, wide), par::made(all, 1 << 14, only));
		sum.products.push((F::ONE, wide, only));
	}
	let (rounds, at, ends) = sumcheck::prove(sum, None, transcript);
	proof.point_rounds = rounds;
	done("to a point");
	proof.values = ends.products.iter().map(|[value, _]| *value).collect();
	transcript.absorb_elements(&proof.values);
	proof.opening = commit::open(&plan.params, &committed, programs, &at, transcript);
	done("the opening");
	proof
}

/// Proves the constraints and the multiplications of `table`: what
/// each leaves is given, and what is sent is put in `part`.
fn prove_checks(
	table: &Table,
	shape: &Shape,
	part: &mut Part,
	transcript: &mut Transcript,
) -> Vec<Vec<Claim>> {
	let circuit = table.circuit;
	let mut checks = Vec::new();
	if !circuit.constraints.is_empty() {
		// Each side, for every constraint of every row, as a word: the
		// constraint lowest, then the row. The words are the bits of
		// three polynomials, and are kept as bits.
		let each = 1usize << shape.constraints;
		let mut sides = vec![[0u32; 3]; each << shape.rows];
		par::chunks(&mut sides, each, each.max(1 << 10), |from, part| {
			for (row, words) in part.chunks_exact_mut(each).enumerate() {
				let word = table.at(from / each + row);
				for (constraint, three) in circuit.constraints.iter().zip(words) {
					for (side, place) in SIDES.iter().zip(three) {
						*place = side(constraint).value(&word);
					}
				}
			}
		});
		let variables = LOG_WORD + shape.constraints + shape.rows;
		let tau = point(variables, transcript);
		let (rounds, at, ends) = sumcheck::prove_bits(&sides, &tau, transcript);
		let ends = [ends.products[0][0], ends.products[0][1], ends.singles[0]];
		transcript.absorb_elements(&ends);
		let zero = Zero { rounds, ends };
		let (bit, rest) = at.split_at(LOG_WORD);
		let (which, row) = rest.split_at(shape.constraints);
		checks.push(constraint_claims(circuit, &zero.ends, bit, which, row));
		part.constraints = Some(zero);
	}
	if !circuit.muls.is_empty() {
		let each = 1usize << shape.muls;
		let mut all = vec![[F::ZERO; 3]; each << shape.rows];
		par::chunks(&mut all, each, each.max(1 << 10), |from, part| {
			for (row, values) in part.chunks_exact_mut(each).enumerate() {
				let word = table.at(from / each + row);
				for (mul, three) in circuit.muls.iter().zip(values) {
					for (side, value) in FACTORS.iter().zip(three) {
						*value = side(mul).value(&word);
					}
				}
			}
		});
		let sides = [0, 1, 2].map(|side| all.iter().map(|three| three[side]).collect());
		drop(all);
		let (zero, at) = prove_zero(sides, shape.muls + shape.rows, transcript);
		let (which, row) = at.split_at(shape.muls);
		checks.push(mul_claims(circuit, &zero.ends, which, row));
		part.muls = Some(zero);
	}
	checks
}

/// Proves what all that `table` sends comes to, and all that it
/// receives, each list made one element by `gamma` and `alpha`: what
/// that leaves is given, and what is sent is put in `part`.
fn prove_bus(
	table: &Table,
	shape: &Shape,
	part: &mut Part,
	gamma: F,
	alpha: F,
	transcript: &mut Transcript,
) -> Vec<Claim> {
	let circuit = table.circuit;
	// What each list of each row is, as one element: the list lowest,
	// then the row. Where there is no list, it is as one of zeros.
	let each = 1usize << shape.slots;
	let listed = |lists: &[Vec<Elements>]| {
		let mut all = vec![gamma; each << shape.rows];
		par::chunks(&mut all, each, each.max(1 << 10), |from, part| {
			for (row, own) in part.chunks_exact_mut(each).enumerate() {
				let word = table.at(from / each + row);
				for (list, place) in lists.iter().zip(own) {
					*place = fingerprint(list, gamma, alpha, &word);
				}
			}
		});
		all
	};
	let tables = [listed(&circuit.sends), listed(&circuit.receives)];
	let (bus, at) = product::prove(&tables, transcript);
	// What is left is each table at the point: which whoever checks
	// has from the proof, and is here worked out.
	let values = [evaluate(&tables[0], &at), evaluate(&tables[1], &at)];
	let (which, row) = at.split_at(shape.slots);
	part.bus = Some(bus);
	bus_claims(circuit, &values, which, row, gamma, alpha)
}

/// Brings the claims `checks` of `table` down to its elements: to the
/// rows, to the bits of a row, and to the sums that ring switching
/// sends. What is sent is put in `part`.
fn prove_reduced(
	table: &Table,
	shape: &Shape,
	checks: Vec<Vec<Claim>>,
	part: &mut Part,
	transcript: &mut Transcript,
) -> Reduced {
	let circuit = table.circuit;
	// To the rows: for each check, the sums over a row's bits that it
	// is of, each under the weights of the rows that it is under.
	let (groups, _) = grouped(circuit, table.public, checks, transcript);
	let cols = 1usize << shape.cols;
	let mut sum = Sum::default();
	for group in &groups {
		let own = eq_table(&group.at);
		let under = rows_under(&group.weights.row, table.words, cols);
		sum.products.push((F::ONE, own.clone(), under));
		let before = rows_under(&group.weights.before, table.words, cols);
		sum.products.push((F::ONE, next_table(&group.at), before));
		if shape.program.is_some() {
			let program = rows_under(&group.weights.program, table.program, circuit.program_cols);
			sum.products.push((F::ONE, own, program));
		}
	}
	let zeta = if groups.is_empty() {
		// With nothing to check, the rows are still opened: at a point
		// that nothing chose.
		point(shape.rows, transcript)
	} else {
		let (rounds, at, ends) = sumcheck::prove(sum, None, transcript);
		part.row_rounds = rounds;
		part.row_ends = ends.products.iter().map(|[_, under]| *under).collect();
		at
	};
	transcript.absorb_elements(&part.row_ends);

	// To the bits of a row: of the rows, and of the program.
	let (of_rows, of_program, _, _) = mixed(&groups, shape, transcript);
	let at_zeta = eq_table(&zeta);
	let bits = bits_at(&at_zeta, table.words, cols);
	let sum = Sum {
		products: vec![(F::ONE, of_rows, bits)],
		singles: Vec::new(),
	};
	let (rounds, at_bits, ends) = sumcheck::prove(sum, None, transcript);
	(part.bit_rounds, part.bit_end) = (rounds, ends.products[0][1]);
	transcript.absorb_elements(&[part.bit_end]);
	let mut at_program = Vec::new();
	if shape.program.is_some() {
		let bits = bits_at(&at_zeta, table.program, circuit.program_cols);
		let sum = Sum {
			products: vec![(F::ONE, of_program, bits)],
			singles: Vec::new(),
		};
		let (rounds, at, ends) = sumcheck::prove(sum, None, transcript);
		(part.program_rounds, part.program_end) = (rounds, ends.products[0][1]);
		transcript.absorb_elements(&[part.program_end]);
		at_program = at;
	}

	// To the elements. The lowest seven coordinates of a bit's point
	// say which bit of its element it is: the rest, which element.
	let mut reduced = Reduced {
		element: at_bits[LOG_BITS..].iter().chain(&zeta).copied().collect(),
		..Reduced::default()
	};
	reduced.weights = eq_table(&reduced.element);
	part.sums = switch::sums(&pack(table.words), &reduced.weights);
	transcript.absorb_elements(&part.sums);
	if shape.program.is_some() {
		reduced.program_element = at_program[LOG_BITS..]
			.iter()
			.chain(&zeta)
			.copied()
			.collect();
		reduced.program_weights = eq_table(&reduced.program_element);
		part.program_sums = switch::sums(&pack(table.program), &reduced.program_weights);
		transcript.absorb_elements(&part.program_sums);
	}
	reduced
}

/// Proves that the three tables `sides` are, at every corner, such
/// that the first two multiplied are the third: with the proof, the
/// point that it leaves the three at.
fn prove_zero(sides: [Vec<F>; 3], variables: usize, transcript: &mut Transcript) -> (Zero, Vec<F>) {
	let tau = point(variables, transcript);
	let [a, b, c] = sides;
	let sum = Sum {
		products: vec![(F::ONE, a, b)],
		singles: vec![(F::ONE, c)],
	};
	let (rounds, at, ends) = sumcheck::prove(sum, Some(&tau), transcript);
	let ends = [ends.products[0][0], ends.products[0][1], ends.singles[0]];
	transcript.absorb_elements(&ends);
	(Zero { rounds, ends }, at)
}

/// Checks such a proof, of tables of `variables` variables: there are
/// the point that it leaves the three sides at, and the three sides
/// there, if it is one.
#[allow(clippy::type_complexity)]
fn check_zero<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	zero: &Zero,
	variables: usize,
) -> Option<(Vec<A::V>, Vec<A::V>)> {
	let tau = alg::point(alg, script, variables);
	let nothing = alg.zero();
	let (at, left) = sumcheck::check(alg, script, variables, Some(&tau), nothing, &zero.rounds)?;
	let ends = script.absorb_elements(alg, &zero.ends);
	let made = alg.add_mul(&ends[2], &ends[0], &ends[1]);
	alg.same(&made, &left)?;
	Some((at, ends))
}

/// A value that a check left, as whoever checks has it: that a sum
/// over the rows' bits, under the weights that `form` is of and the
/// weights of the rows at `at`, comes to `value`.
struct Held<'a, V> {
	form: Form<'a, V>,
	at: Vec<V>,
	value: V,
}

/// A value that a check left, with the challenge that it is under
/// when the claims of a table are made one.
type Scaled<'a, V> = (V, Held<'a, V>);

/// What a proof leaves to be opened, when all else of it holds: the
/// commitment to the tables' rows, as a root; the point; and what the
/// rows' polynomial is to be there, and the programs'.
pub struct Rest<V, R> {
	pub root: R,
	pub at: Vec<V>,
	pub value: V,
	pub joined: Option<V>,
	/// Each table's public values as they were taken in: a value for
	/// each word.
	pub public: Vec<Vec<V>>,
}

/// Whether `proof` shows tables to satisfy their circuits, and what
/// they send on the bus to be what they receive: the tables that
/// `stated` says, in that order. `programs` is the root of the
/// commitment to their programs, if any of the circuits has one.
/// Nothing that a proof holds can make this fail otherwise than by
/// saying no.
pub fn verify(
	template: &Params,
	stated: &[Stated],
	programs: Option<&Digest>,
	proof: &Proof,
	transcript: &mut Transcript,
) -> bool {
	let Some(rest) = check(&mut Field, transcript, template, stated, programs, proof) else {
		return false;
	};
	let params = Plan::new(template, stated).params;
	let joiner = programs.zip(rest.joined);
	commit::verify(
		&params,
		&rest.root,
		joiner,
		&rest.at,
		rest.value,
		&proof.opening,
		transcript,
	)
}

/// Checks `proof`, its opening and all: [`verify`] is this over the
/// field's arithmetic, with the opening's leaves as they are sent. It
/// is written over any arithmetic, its transcript and what shows it
/// leaves ([`crate::alg`], [`crate::commit::Opens`]). What is given, if
/// the proof holds, is each table's public values as they were taken
/// in: a value for each word.
pub fn check_with<A: Alg, S: Script<A>, O: Opens<A, S>>(
	alg: &mut A,
	script: &mut S,
	opens: &mut O,
	template: &Params,
	stated: &[Stated],
	programs: Option<&S::Root>,
	proof: &Proof,
) -> Option<Vec<Vec<A::V>>> {
	let rest = check(alg, script, template, stated, programs, proof)?;
	let params = Plan::new(template, stated).params;
	let joiner = programs.zip(rest.joined.as_ref());
	let (root, at, value) = (&rest.root, &rest.at, &rest.value);
	commit::check(
		alg,
		script,
		opens,
		&params,
		root,
		joiner,
		at,
		value,
		&proof.opening,
	)?;
	Some(rest.public)
}

/// Checks all of `proof` but the opening of its commitment, which is
/// left to whoever calls: there is what is to be opened, if the rest
/// holds. It is written over any arithmetic and its transcript
/// ([`crate::alg`]): over the field's it checks, and [`verify`] is that
/// with the opening.
pub fn check<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	template: &Params,
	stated: &[Stated],
	programs: Option<&S::Root>,
	proof: &Proof,
) -> Option<Rest<A::V, S::Root>> {
	let plan = Plan::new(template, stated);
	assert!(
		programs.is_some() == plan.params.join.is_some(),
		"a program, or none"
	);
	if proof.parts.len() != stated.len() {
		return None;
	}
	let (public, root) = begin(alg, script, stated, programs, &proof.root);
	let mut nonces = proof.nonces.iter().copied();

	// Each table's constraints and multiplications.
	let mut checks: Vec<Vec<Vec<Held<A::V>>>> = Vec::with_capacity(stated.len());
	for ((table, shape), part) in stated.iter().zip(&plan.shapes).zip(&proof.parts) {
		checks.push(check_checks(alg, script, table.circuit, shape, part)?);
	}

	// The bus, of them all: all that is sent, multiplied together, is
	// all that is received.
	if plan.shapes.iter().any(|shape| shape.longest > 0) {
		let gamma = script.ground(alg, plan.bus_bits(), || nonces.next())?;
		let alpha = script.challenge(alg);
		let (mut sent, mut received) = (alg.one(), alg.one());
		let all = stated
			.iter()
			.zip(&plan.shapes)
			.zip(&proof.parts)
			.zip(&mut checks)
			.zip(&public);
		for ((((table, shape), part), checks), public) in all {
			if part.bus.is_some() != (shape.longest > 0) {
				return None;
			}
			let Some(bus) = &part.bus else {
				continue;
			};
			let depth = shape.slots + shape.rows;
			let (at, values, products) = product::check(alg, script, depth, 2, bus)?;
			sent = alg.mul(&sent, &products[0]);
			received = alg.mul(&received, &products[1]);
			// With what the table itself sends: its public values,
			// once. No row has a place for such a list, where every
			// list that is received has one: so a list of nothing,
			// which is `gamma`, is put with what is received, and the
			// two sides are of as many lists.
			for list in &table.circuit.public_sends {
				let own = fingerprint_of(alg, list, &gamma, &alpha, public);
				sent = alg.mul(&sent, &own);
				received = alg.mul(&received, &gamma);
			}
			let (which, row) = at.split_at(shape.slots);
			let each = alg::eq_table(alg, which);
			let lists = [&table.circuit.sends, &table.circuit.receives];
			let mut held = Vec::with_capacity(2);
			for (lists, value) in lists.into_iter().zip(values) {
				held.push(Held {
					form: Form::Bus {
						lists,
						each: each.clone(),
						gamma: gamma.clone(),
						alpha: alpha.clone(),
					},
					at: row.to_vec(),
					value,
				});
			}
			checks.push(held);
		}
		alg.same(&sent, &received)?;
	} else if proof.parts.iter().any(|part| part.bus.is_some()) {
		return None;
	}

	// Each table's claims, down to the elements.
	let mut reduced = Vec::with_capacity(stated.len());
	let all = stated
		.iter()
		.zip(&plan.shapes)
		.zip(&proof.parts)
		.zip(checks)
		.zip(&public);
	for ((((table, shape), part), checks), public) in all {
		reduced.push(check_reduced(
			alg,
			script,
			table.circuit,
			public,
			shape,
			checks,
			part,
		)?);
	}

	// One sum over the elements of them all.
	let with_program = plan
		.shapes
		.iter()
		.filter(|shape| shape.program.is_some())
		.count();
	let thetas = alg::scales(alg, script, stated.len());
	let program_thetas = alg::point(alg, script, with_program);
	let omega = script.ground(alg, template.charge(LOG_BITS), || nonces.next())?;
	if nonces.next().is_some() {
		return None;
	}
	let mut added = vec![alg.zero(); BITS];
	let mut next_program = program_thetas.iter();
	for (reduced, theta) in reduced.iter().zip(&thetas) {
		for (sum, more) in added.iter_mut().zip(&reduced.sums) {
			*sum = alg.add_mul(sum, theta, more);
		}
		if !reduced.program_sums.is_empty() {
			let theta = next_program.next()?;
			for (sum, more) in added.iter_mut().zip(&reduced.program_sums) {
				*sum = alg.add_mul(sum, theta, more);
			}
		}
	}
	let claim = switch::claim(alg, &omega, &added);

	// To a point: the weights there are each table's in its part of
	// the whole.
	let variables = plan.rows.variables;
	if proof.values.len() != 1 + plan.params.join.iter().len() {
		return None;
	}
	let (at, left) = sumcheck::check(alg, script, variables, None, claim, &proof.point_rounds)?;
	let values = script.absorb_elements(alg, &proof.values);
	let mut weight = alg.zero();
	let each = plan
		.shapes
		.iter()
		.zip(&plan.rows.at)
		.zip(&reduced)
		.zip(&thetas);
	for (((shape, part), reduced), theta) in each {
		let (part, variables) = ((*part)?, shape.variables());
		let own = switch::weight_at(alg, &omega, theta, &reduced.element, &at[..variables]);
		let within = part_at(alg, part, variables, &at);
		weight = alg.add_mul(&weight, &within, &own);
	}
	let mut made = alg.mul(&values[0], &weight);
	if let Some(join) = plan.params.join {
		let (low, high) = at.split_at(join);
		// The programs' weights are nothing but where the lowest
		// variables are zeros.
		let mut zeros = alg.one();
		for r in low {
			let one = alg.one();
			let not = alg.add(&one, r);
			zeros = alg.mul(&zeros, &not);
		}
		let mut weight = alg.zero();
		let mut next_program = program_thetas.iter();
		for ((shape, part), reduced) in plan.shapes.iter().zip(&plan.programs.at).zip(&reduced) {
			if let (Some(variables), Some(part)) = (shape.program_variables(), part) {
				let theta = next_program.next()?;
				let element = &reduced.program_element;
				let own = switch::weight_at(alg, &omega, theta, element, &high[..variables]);
				let within = part_at(alg, *part, variables, high);
				weight = alg.add_mul(&weight, &within, &own);
			}
		}
		let scaled = alg.mul(&weight, &zeros);
		made = alg.add_mul(&made, &values[1], &scaled);
	}
	alg.same(&made, &left)?;
	let mut values = values.into_iter();
	Some(Rest {
		root,
		at,
		value: values.next()?,
		joined: values.next(),
		public,
	})
}

/// Checks the constraints and the multiplications of a table of
/// `circuit`: what each leaves is given.
fn check_checks<'a, A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	circuit: &'a Circuit,
	shape: &Shape,
	part: &Part,
) -> Option<Vec<Vec<Held<'a, A::V>>>> {
	let mut checks = Vec::new();
	if part.constraints.is_some() == circuit.constraints.is_empty() {
		return None;
	}
	if let Some(zero) = &part.constraints {
		let variables = LOG_WORD + shape.constraints + shape.rows;
		let (at, ends) = check_zero(alg, script, zero, variables)?;
		let (bit, rest) = at.split_at(LOG_WORD);
		let (which, row) = rest.split_at(shape.constraints);
		let (bits, each) = (alg::eq_table(alg, bit), alg::eq_table(alg, which));
		let mut held = Vec::with_capacity(3);
		for (side, value) in SIDES.into_iter().zip(ends) {
			held.push(Held {
				form: Form::Constraint {
					side,
					each: each.clone(),
					bits: bits.clone(),
				},
				at: row.to_vec(),
				value,
			});
		}
		checks.push(held);
	}
	if part.muls.is_some() == circuit.muls.is_empty() {
		return None;
	}
	if let Some(zero) = &part.muls {
		let (at, ends) = check_zero(alg, script, zero, shape.muls + shape.rows)?;
		let (which, row) = at.split_at(shape.muls);
		let each = alg::eq_table(alg, which);
		let mut held = Vec::with_capacity(3);
		for (side, value) in FACTORS.into_iter().zip(ends) {
			held.push(Held {
				form: Form::Mul {
					side,
					each: each.clone(),
				},
				at: row.to_vec(),
				value,
			});
		}
		checks.push(held);
	}
	Some(checks)
}

/// Where a table's claims were brought to, as whoever checks has it:
/// the points of the elements of its rows and of its program, and the
/// sums that ring switching sent for each.
struct Brought<V> {
	element: Vec<V>,
	sums: Vec<V>,
	program_element: Vec<V>,
	program_sums: Vec<V>,
}

/// Follows the claims `checks` of a table down to its elements, by
/// what `part` has: there is where they are brought to, if all of it
/// holds. `public` is the table's public values, a value for each
/// word.
fn check_reduced<A: Alg, S: Script<A>>(
	alg: &mut A,
	script: &mut S,
	circuit: &Circuit,
	public: &[A::V],
	shape: &Shape,
	checks: Vec<Vec<Held<A::V>>>,
	part: &Part,
) -> Option<Brought<A::V>> {
	// The claims are made one, each under a challenge of its own, the
	// first under one: less what is the same on every row.
	let mut total = alg.zero();
	let mut scaled: Vec<Vec<Scaled<A::V>>> = Vec::with_capacity(checks.len());
	for claims in checks {
		let mut group = Vec::with_capacity(claims.len());
		for claim in claims {
			let scale = match scaled.is_empty() && group.is_empty() {
				true => alg.one(),
				false => script.challenge(alg),
			};
			let fixed = claim.form.fixed(alg, circuit, public);
			let rest = alg.add(&claim.value, &fixed);
			total = alg.add_mul(&total, &scale, &rest);
			group.push((scale, claim));
		}
		scaled.push(group);
	}

	// To the rows.
	let per = if shape.program.is_some() { 3 } else { 2 };
	if part.row_ends.len() != per * scaled.len() {
		return None;
	}
	let (zeta, ends) = if scaled.is_empty() {
		if !part.row_rounds.is_empty() {
			return None;
		}
		let zeta = alg::point(alg, script, shape.rows);
		(zeta, script.absorb_elements(alg, &part.row_ends))
	} else {
		let (zeta, left) = sumcheck::check(alg, script, shape.rows, None, total, &part.row_rounds)?;
		let ends = script.absorb_elements(alg, &part.row_ends);
		// Each sum that was sent, under what its rows' weights are at
		// the point: the weights of the group's own point for a row's
		// bits and the program's, and those moved for the row before's.
		let mut made = alg.zero();
		for (group, ends) in scaled.iter().zip(ends.chunks_exact(per)) {
			let at = &group[0].1.at;
			let own = alg::eq(alg, at, &zeta);
			let next = next_at(alg, at, &zeta);
			made = alg.add_mul(&made, &own, &ends[0]);
			made = alg.add_mul(&made, &next, &ends[1]);
			if per == 3 {
				made = alg.add_mul(&made, &own, &ends[2]);
			}
		}
		alg.same(&made, &left)?;
		(zeta, ends)
	};

	// To the bits of a row: the sums that were sent are made one, a
	// group's own and then the row before's each under a challenge,
	// and the program's likewise.
	let of_rows = alg::scales(alg, script, 2 * scaled.len());
	let of_program = alg::scales(alg, script, shape.program.map_or(0, |_| scaled.len()));
	let (mut rows_left, mut program_left) = (alg.zero(), alg.zero());
	for (at, ends) in ends.chunks_exact(per).enumerate() {
		rows_left = alg.add_mul(&rows_left, &of_rows[2 * at], &ends[0]);
		rows_left = alg.add_mul(&rows_left, &of_rows[2 * at + 1], &ends[1]);
		if per == 3 {
			program_left = alg.add_mul(&program_left, &of_program[at], &ends[2]);
		}
	}
	let variables = LOG_WORD + shape.cols;
	let (at_bits, left) =
		sumcheck::check(alg, script, variables, None, rows_left, &part.bit_rounds)?;
	let bit_end = script.absorb_elements(alg, &[part.bit_end]).swap_remove(0);
	// What the weights of the rows' bits are at the point: each claim's
	// own, read from the circuit there.
	let (bit, word) = at_bits.split_at(LOG_WORD);
	let (bit, word) = (alg::eq_table(alg, bit), alg::eq_table(alg, word));
	let mut weight = alg.zero();
	for (at, group) in scaled.iter().enumerate() {
		for (scale, claim) in group {
			let own = claim.form.at(alg, circuit, Source::Row, &bit, &word);
			let before = claim.form.at(alg, circuit, Source::Before, &bit, &word);
			let own = alg.mul(&of_rows[2 * at], &own);
			let both = alg.add_mul(&own, &of_rows[2 * at + 1], &before);
			weight = alg.add_mul(&weight, scale, &both);
		}
	}
	let made = alg.mul(&weight, &bit_end);
	alg.same(&made, &left)?;

	let mut at_program = Vec::new();
	let mut program_end = alg.zero();
	match shape.program {
		Some(cols) => {
			let variables = LOG_WORD + cols;
			let rounds = &part.program_rounds;
			let (at, left) = sumcheck::check(alg, script, variables, None, program_left, rounds)?;
			program_end = script
				.absorb_elements(alg, &[part.program_end])
				.swap_remove(0);
			let (bit, word) = at.split_at(LOG_WORD);
			let (bit, word) = (alg::eq_table(alg, bit), alg::eq_table(alg, word));
			let mut weight = alg.zero();
			for (group, of_program) in scaled.iter().zip(&of_program) {
				for (scale, claim) in group {
					let own = claim.form.at(alg, circuit, Source::Program, &bit, &word);
					let own = alg.mul(of_program, &own);
					weight = alg.add_mul(&weight, scale, &own);
				}
			}
			let made = alg.mul(&weight, &program_end);
			alg.same(&made, &left)?;
			at_program = at;
		}
		None if !part.program_rounds.is_empty() || part.program_end != F::ZERO => return None,
		None => {}
	}

	// To the elements: the sums that are sent are, under the weights
	// of the bits, the bits' polynomial at the point.
	let sent = shape.program.map_or(0, |_| BITS);
	if part.sums.len() != BITS || part.program_sums.len() != sent {
		return None;
	}
	let sums = script.absorb_elements(alg, &part.sums);
	let of_bits = alg::eq_table(alg, &at_bits[..LOG_BITS]);
	let made = alg::dot(alg, &of_bits, &sums);
	alg.same(&made, &bit_end)?;
	let mut brought = Brought {
		element: at_bits[LOG_BITS..].iter().chain(&zeta).cloned().collect(),
		sums,
		program_element: Vec::new(),
		program_sums: Vec::new(),
	};
	if shape.program.is_some() {
		brought.program_sums = script.absorb_elements(alg, &part.program_sums);
		let of_bits = alg::eq_table(alg, &at_program[..LOG_BITS]);
		let made = alg::dot(alg, &of_bits, &brought.program_sums);
		alg.same(&made, &program_end)?;
		brought.program_element = at_program[LOG_BITS..]
			.iter()
			.chain(&zeta)
			.cloned()
			.collect();
	}
	Some(brought)
}

#[cfg(test)]
mod test {
	use crate::alg::{Alg, Field, Script};
	use crate::argument::{
		Layout, Proof, Stated, Zero, check, commit_programs, next_at, next_table, pack, part_at,
		prove, verify,
	};
	use crate::circuit::{
		Broken, Circuit, Concrete, Ctx, Expr, Source, Sum, Symbolic, Table, balanced, compress,
	};
	use crate::commit::{Committed, Params};
	use crate::field::F;
	use crate::multilinear::evaluate;
	use crate::product;
	use crate::random::Rng;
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
			queries: 6,
			query_bits: 0,
			round_bits: 0,
		}
	}

	/// `count` words of no pattern, the same each time for a `seed`.
	fn words(seed: u8, count: usize) -> Vec<u32> {
		let mut rng = Rng::from_seed(&[seed; 32]);
		(0..count)
			.map(|_| u32::from_le_bytes(rng.bytes()))
			.collect()
	}

	/// A table that is kept whole: a circuit, its rows, its program and
	/// its public values.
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

		/// A proof of this table alone, and the transcript as it
		/// leaves it.
		fn prove(&self) -> (Proof, Transcript) {
			prove_all(&small(), std::slice::from_ref(self))
		}

		/// Whether `proof` is taken for this table alone.
		fn takes(&self, proof: &Proof) -> bool {
			takes_all(&small(), std::slice::from_ref(self), proof)
		}
	}

	/// The commitment to the programs of `wholes`, if any has one.
	fn programs(template: &Params, wholes: &[Whole]) -> Option<Committed> {
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let any = wholes.iter().any(|whole| !whole.program.is_empty());
		any.then(|| commit_programs(template, &tables))
	}

	/// A proof of `wholes` together, and the transcript as it leaves
	/// it.
	fn prove_all(template: &Params, wholes: &[Whole]) -> (Proof, Transcript) {
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let programs = programs(template, wholes);
		let mut transcript = Transcript::new(b"argument");
		let proof = prove(template, &tables, programs.as_ref(), &mut transcript);
		(proof, transcript)
	}

	/// What checking `proof` for `wholes` together comes to, and the
	/// transcript as it leaves it.
	fn check_all(template: &Params, wholes: &[Whole], proof: &Proof) -> (bool, Transcript) {
		let tables: Vec<Table> = wholes.iter().map(Whole::table).collect();
		let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
		let root = programs(template, wholes).map(|programs| programs.root());
		let mut transcript = Transcript::new(b"argument");
		let taken = verify(template, &stated, root.as_ref(), proof, &mut transcript);
		(taken, transcript)
	}

	/// Whether `proof` is taken for `wholes` together.
	fn takes_all(template: &Params, wholes: &[Whole], proof: &Proof) -> bool {
		check_all(template, wholes, proof).0
	}

	/// A table of `rows` rows, each one compression of BLAKE3: with
	/// nothing but constraints.
	fn compressions(rows: usize) -> Whole {
		fn row<C: Ctx>(c: &mut C) {
			let cv: [C::V; 8] = std::array::from_fn(|_| c.free());
			let block: [C::V; 16] = std::array::from_fn(|_| c.free());
			let tail: [C::V; 4] = std::array::from_fn(|_| c.free());
			compress(c, &cv, &block, &tail);
		}
		let mut symbolic = Symbolic::new();
		row(&mut symbolic);
		let circuit = symbolic.finish(0, 0);
		let mut all = Vec::new();
		for at in 0..rows {
			let free = words(at as u8, 28);
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			row(&mut concrete);
			let mut made = concrete.words;
			made.resize(1 << circuit.log_cols, 0);
			all.extend(made);
		}
		Whole {
			circuit,
			words: all,
			program: Vec::new(),
			public: Vec::new(),
		}
	}

	/// A table of `rows` rows, each two additions: small, and with
	/// nothing but constraints.
	fn additions(rows: usize) -> Whole {
		fn row<C: Ctx>(c: &mut C) {
			let (a, b) = (c.free(), c.free());
			let sum = c.add(&a, &b);
			let turned = c.rotr(&sum, 3);
			c.add(&turned, &a);
		}
		let mut symbolic = Symbolic::new();
		row(&mut symbolic);
		let circuit = symbolic.finish(0, 0);
		let mut all = Vec::new();
		for at in 0..rows {
			let free = words(50 + at as u8, 2);
			let mut concrete = Concrete::new(&free, &[], &[], &[]);
			row(&mut concrete);
			all.extend(concrete.words);
		}
		Whole {
			circuit,
			words: all,
			program: Vec::new(),
			public: Vec::new(),
		}
	}

	/// What a row of the table below computes: with two free words and
	/// an element of four, a sum of the two with the row before's
	/// first, and what the program and the public value make of it.
	fn mixed_row<C: Ctx>(c: &mut C) -> [C::V; 4] {
		let element: [C::V; 4] = std::array::from_fn(|_| c.free());
		let (a, b) = (c.free(), c.free());
		let before = c.of(Source::Before, 4);
		let tag = c.of(Source::Program, 0);
		let public = c.of(Source::Public, 0);
		let sum = c.add(&a, &b);
		let more = c.add(&sum, &before);
		let masked = c.and(&more, &tag);
		let turned = c.rotr(&masked, 9);
		let mixed = c.xor(&turned, &public);
		c.checkpoint(&mixed);
		element
	}

	/// A table that uses all that a circuit has: constraints, a
	/// multiplication, the bus, the row before, a program and a public
	/// value. A row's element squared is what its program holds; it
	/// sends its element under its program's first word, and receives
	/// the row before's under the public value. So what is sent is
	/// what is received when every program's first word is the public
	/// value.
	fn mixed_table(rows: usize, tags: &[u32]) -> Whole {
		let mut symbolic = Symbolic::new();
		let element = mixed_row(&mut symbolic);
		let at = symbolic.place(&element[0]);
		let own = Sum::of(Source::Row, at, 4);
		symbolic.mul(own.clone(), own.clone(), Sum::of(Source::Program, 4, 4));
		symbolic.send(vec![Sum::of(Source::Program, 0, 1), own]);
		let before = Sum::of(Source::Before, at, 4);
		symbolic.receive(vec![Sum::of(Source::Public, 0, 1), before]);
		let circuit = symbolic.finish(8, 1);
		assert_eq!(circuit.log_cols, 4);

		let public = vec![9u32];
		let free: Vec<Vec<u32>> = (0..rows).map(|at| words(100 + at as u8, 6)).collect();
		let (mut all, mut program) = (Vec::new(), Vec::new());
		for at in 0..rows {
			// The program: the number that the row sends under, and
			// its element squared.
			let element = pack(&free[at][..4])[0].square();
			let squared = (0..4).map(|i| (element.0 >> (32 * i)) as u32);
			let mut held = vec![tags[at % tags.len()], 0, 0, 0];
			held.extend(squared);
			// All that is read of the row before is its fifth word,
			// which is free.
			let mut before = vec![0u32; 5];
			before[4] = free[(at + rows - 1) % rows][4];
			let mut concrete = Concrete::new(&free[at], &before, &held, &public);
			mixed_row(&mut concrete);
			let mut made = concrete.words;
			made.resize(16, 0);
			all.extend(made);
			program.extend(held);
		}
		Whole {
			circuit,
			words: all,
			program,
			public,
		}
	}

	/// A table whose rows each put a number and an element on the bus:
	/// those of `lists`, in the first rows, and nothing in the rest.
	/// They are sent if `sends`, and received if not.
	fn passing(sends: bool, lists: &[(u32, F)], rows: usize) -> Whole {
		let mut symbolic = Symbolic::new();
		let free: [Expr; 5] = std::array::from_fn(|_| symbolic.free());
		let at = symbolic.place(&free[0]);
		let list = vec![Sum::of(Source::Row, at + 4, 1), Sum::of(Source::Row, at, 4)];
		match sends {
			true => symbolic.send(list),
			false => symbolic.receive(list),
		}
		let circuit = symbolic.finish(0, 0);
		let mut all = vec![0u32; rows << circuit.log_cols];
		for (row, (number, element)) in all.chunks_exact_mut(8).zip(lists) {
			for (i, word) in row[..4].iter_mut().enumerate() {
				*word = (element.0 >> (32 * i)) as u32;
			}
			row[4] = *number;
		}
		Whole {
			circuit,
			words: all,
			program: Vec::new(),
			public: Vec::new(),
		}
	}

	/// Two tables of which the first sends what the second receives,
	/// in another order: the first of twice the rows, half of which
	/// send nothing.
	fn passed() -> [Whole; 2] {
		let elements = elements(77, 4);
		let lists: Vec<(u32, F)> = (5..9).zip(elements).collect();
		let turned = [lists[2], lists[0], lists[3], lists[1]];
		[passing(true, &lists, 8), passing(false, &turned, 4)]
	}

	/// The field's arithmetic, with what is done by it counted: so that
	/// what a check costs a verifier that is tables is known.
	#[derive(Default)]
	struct Counted {
		products: usize,
		sums: usize,
		same: usize,
	}

	impl Alg for Counted {
		type V = F;

		fn constant(&mut self, value: F) -> F {
			value
		}

		fn add(&mut self, a: &F, b: &F) -> F {
			self.sums += 1;
			*a + *b
		}

		fn mul(&mut self, a: &F, b: &F) -> F {
			self.products += 1;
			*a * *b
		}

		fn same(&mut self, a: &F, b: &F) -> Option<()> {
			self.same += 1;
			(a == b).then_some(())
		}

		fn bits(&mut self, _: &F) -> Option<Vec<F>> {
			None
		}
	}

	/// A transcript for that arithmetic: the one that there is.
	struct Scripted(Transcript);

	impl Script<Counted> for Scripted {
		type Root = [u8; 32];
		type Index = u64;

		fn absorb(&mut self, _: &mut Counted, bytes: &[u8]) {
			self.0.absorb(bytes);
		}

		fn absorb_root(&mut self, _: &mut Counted, root: &[u8; 32]) {
			self.0.absorb(root);
		}

		fn root(&mut self, _: &mut Counted, sent: &[u8; 32]) -> [u8; 32] {
			self.0.absorb(sent);
			*sent
		}

		fn absorb_elements(&mut self, _: &mut Counted, sent: &[F]) -> Vec<F> {
			self.0.absorb_elements(sent);
			sent.to_vec()
		}

		fn challenge(&mut self, _: &mut Counted) -> F {
			self.0.challenge()
		}

		fn ground(
			&mut self,
			_: &mut Counted,
			_: u32,
			_: impl FnOnce() -> Option<u64>,
		) -> Option<F> {
			Some(self.0.challenge())
		}

		fn index(&mut self, _: &mut Counted, bits: u32) -> u64 {
			self.0.index(bits)
		}
	}

	#[test]
	fn argument_counted() {
		// The check is one code, whatever it is run over: over an
		// arithmetic that counts, it comes to the same and says what
		// it took. All but the opening, for a table of compressions:
		// most of it is the reading of the circuit, a product for each
		// word that a constraint names.
		let whole = compressions(2);
		let (proof, _) = whole.prove();
		let stated = [Stated::of(&whole.table())];
		let mut counted = Counted::default();
		let mut transcript = Scripted(Transcript::new(b"argument"));
		let rest = check(
			&mut counted,
			&mut transcript,
			&small(),
			&stated,
			None,
			&proof,
		);
		assert!(rest.is_some());
		let done = (counted.products, counted.sums, counted.same);
		assert_eq!(done, COUNTED, "what a check takes has changed");
	}

	#[test]
	#[should_panic(expected = "public values that are read by their bits")]
	fn argument_counted_bits() {
		// A circuit whose constraints read a public value by its bits
		// is not one that an arithmetic without bits can check: it is
		// told of, and not taken for checked.
		let whole = [mixed_table(4, &[9])];
		let (proof, _) = prove_all(&small(), &whole);
		let stated = [Stated::of(&whole[0].table())];
		let root = programs(&small(), &whole).map(|programs| programs.root());
		let mut transcript = Scripted(Transcript::new(b"argument"));
		let mut counted = Counted::default();
		check(
			&mut counted,
			&mut transcript,
			&small(),
			&stated,
			root.as_ref(),
			&proof,
		);
	}

	/// What the check of a table of two compressions takes, but for
	/// its opening: products, sums, and things found the same.
	const COUNTED: (usize, usize, usize) = (63_050, 120_283, 5);

	/// That `shaped` has the shape of `proof`, in all that the tables
	/// and the parameters fix.
	fn same_shape(shaped: &Proof, proof: &Proof) {
		assert_eq!(shaped.nonces.len(), proof.nonces.len());
		assert_eq!(shaped.parts.len(), proof.parts.len());
		for (shaped, part) in shaped.parts.iter().zip(&proof.parts) {
			for (shaped, zero) in [
				(&shaped.constraints, &part.constraints),
				(&shaped.muls, &part.muls),
			] {
				let rounds = |zero: &Option<Zero>| zero.as_ref().map(|zero| zero.rounds.len());
				assert_eq!(rounds(shaped), rounds(zero));
			}
			let levels = |bus: &Option<product::Proof>| {
				let rounds = |level: &product::Level| (level.rounds.len(), level.ends.len());
				bus.as_ref().map(|bus| {
					(
						bus.products.len(),
						bus.levels.iter().map(rounds).collect::<Vec<_>>(),
					)
				})
			};
			assert_eq!(levels(&shaped.bus), levels(&part.bus));
			assert_eq!(shaped.row_rounds.len(), part.row_rounds.len());
			assert_eq!(shaped.row_ends.len(), part.row_ends.len());
			assert_eq!(shaped.bit_rounds.len(), part.bit_rounds.len());
			assert_eq!(shaped.program_rounds.len(), part.program_rounds.len());
			assert_eq!(shaped.sums.len(), part.sums.len());
			assert_eq!(shaped.program_sums.len(), part.program_sums.len());
		}
		assert_eq!(shaped.point_rounds.len(), proof.point_rounds.len());
		assert_eq!(shaped.values.len(), proof.values.len());
		assert_eq!(shaped.opening.rounds.len(), proof.opening.rounds.len());
		assert_eq!(shaped.opening.nonces.len(), proof.opening.nonces.len());
		assert_eq!(shaped.opening.roots.len(), proof.opening.roots.len());
		assert_eq!(shaped.opening.last.len(), proof.opening.last.len());
	}

	#[test]
	fn argument_shaped() {
		// What stands in a proof's place has a proof's shape: for
		// tables of every kind, with work asked and without.
		let [sender, receiver] = passed();
		let nothing = Whole {
			circuit: Circuit {
				log_cols: 3,
				..Circuit::default()
			},
			words: words(1, 32),
			program: Vec::new(),
			public: Vec::new(),
		};
		let mut worked = small();
		worked.round_bits = 125;
		worked.query_bits = 3;
		let sets = [
			vec![additions(2)],
			vec![mixed_table(4, &[9])],
			vec![nothing],
			vec![
				sender,
				mixed_table(2, &[9]),
				receiver,
				additions(1),
				mixed_table(4, &[9]),
			],
		];
		for template in [small(), worked] {
			for set in &sets {
				let (proof, _) = prove_all(&template, set);
				let tables: Vec<Table> = set.iter().map(Whole::table).collect();
				let stated: Vec<Stated> = tables.iter().map(Stated::of).collect();
				same_shape(&Proof::shaped(&template, &stated), &proof);
			}
		}
	}

	#[test]
	fn argument_layout() {
		// Each polynomial has a part of the whole, the largest first,
		// and each part begins at a multiple of its length.
		let layout = Layout::new(&[Some(3), None, Some(5), Some(3)], 0);
		assert_eq!(layout.at, [Some(32), None, Some(0), Some(40)]);
		assert_eq!(layout.variables, 6);
		assert_eq!(Layout::new(&[Some(3)], 0).variables, 3);
		assert_eq!(Layout::new(&[Some(3)], 5).variables, 5);
		assert_eq!(Layout::new(&[None, None], 2).at, [None, None]);
		// The whole is each in its part, and nothing elsewhere.
		let parts = [elements(1, 8), elements(2, 32), elements(3, 8)];
		let whole = layout.whole(parts.iter().cloned());
		assert_eq!(whole.len(), 64);
		assert_eq!(whole[32..40], parts[0]);
		assert_eq!(whole[..32], parts[1]);
		assert_eq!(whole[40..48], parts[2]);
		assert!(whole[48..].iter().all(|e| *e == F::ZERO));
		// How much of a point is in a part is the polynomial that is
		// one at the part's corners and nothing at the others.
		let r = elements(4, 6);
		for (at, variables) in [(32, 3), (0, 5), (40, 3), (0, 6), (63, 0)] {
			let within = |corner: usize| F((corner >> variables == at >> variables) as u128);
			let table: Vec<F> = (0..64).map(within).collect();
			assert_eq!(part_at(&mut Field, at, variables, &r), evaluate(&table, &r));
		}
	}

	#[test]
	fn argument_tables() {
		// What one table sends, another receives: neither is proven by
		// itself, and the two are together.
		let pair = passed();
		let tables = [pair[0].table(), pair[1].table()];
		assert!(balanced(&tables));
		assert!(!balanced(&tables[..1]) && !balanced(&tables[1..]));
		for alone in &pair {
			assert!(!alone.takes(&alone.prove().0));
		}
		let (proof, prover) = prove_all(&small(), &pair);
		assert_eq!(check_all(&small(), &pair, &proof), (true, prover));
		assert_eq!(proof.parts.len(), 2);

		// With others that have nothing to do with them, of other
		// sizes, with a program and without: in any order.
		let [sender, receiver] = pair;
		let all = [
			additions(2),
			sender,
			mixed_table(4, &[9]),
			receiver,
			compressions(1),
		];
		let (proof, prover) = prove_all(&small(), &all);
		assert_eq!(check_all(&small(), &all, &proof), (true, prover));
		assert_eq!(proof.parts.len(), 5);
		assert_eq!(proof.values.len(), 2);
		// Each part is its own table's: the same proof is not one for
		// the tables in another order.
		let mut turned = all;
		turned.swap(1, 3);
		assert!(!takes_all(&small(), &turned, &proof));
	}

	#[test]
	fn argument_tables_not_satisfied() {
		// A list that is received and was not sent.
		let [sender, mut receiver] = passed();
		receiver.words[8] ^= 1;
		let pair = [sender, receiver];
		assert!(!balanced(&[pair[0].table(), pair[1].table()]));
		assert!(!takes_all(&small(), &pair, &prove_all(&small(), &pair).0));
		// One that is sent twice and received once.
		let [mut sender, receiver] = passed();
		let first: Vec<u32> = sender.words[..8].to_vec();
		sender.words[32..40].copy_from_slice(&first);
		let pair = [sender, receiver];
		assert!(!takes_all(&small(), &pair, &prove_all(&small(), &pair).0));
		// And a table among several that does not satisfy its own
		// circuit, the bus being as it should.
		let [sender, receiver] = passed();
		let mut broken = additions(4);
		broken.words[6] ^= 1;
		assert!(matches!(
			broken.table().broken(),
			Some(Broken::Constraint { row: 1, .. })
		));
		let all = [sender, broken, receiver];
		assert!(!takes_all(&small(), &all, &prove_all(&small(), &all).0));
	}

	#[test]
	fn argument_tables_altered() {
		let [sender, receiver] = passed();
		let all = [sender, mixed_table(2, &[9]), receiver, mixed_table(4, &[9])];
		let (proof, _) = prove_all(&small(), &all);
		assert!(takes_all(&small(), &all, &proof));
		let refused = |what: &str, alter: &dyn Fn(&mut Proof)| {
			let mut altered = proof.clone();
			alter(&mut altered);
			assert!(!takes_all(&small(), &all, &altered), "{}", what);
		};
		// Two programs, of unlike lengths, are one polynomial that
		// joins: and the tables' rows are one.
		assert_eq!(proof.values.len(), 2);
		for part in 0..4 {
			refused("the bits' value", &|p| p.parts[part].bit_end += F::ONE);
			refused("a sum", &|p| p.parts[part].sums[part] += F::ONE);
			refused("a sum over a row", &|p| p.parts[part].row_ends[0] += F::ONE);
			refused("a product", &|p| {
				p.parts[part].bus.as_mut().unwrap().products[1] += F::ONE
			});
		}
		for part in [1, 3] {
			refused("a program's value", &|p| {
				p.parts[part].program_end += F::ONE
			});
			refused("a program's sum", &|p| {
				p.parts[part].program_sums[100] += F::ONE
			});
		}
		// What two tables send and receive, each made wrong so that
		// the two together still come to the same.
		refused("two products", &|p| {
			let by = F(3);
			let sent = &mut p.parts[0].bus.as_mut().unwrap().products[0];
			*sent *= by;
			let received = &mut p.parts[2].bus.as_mut().unwrap().products[1];
			*received *= by;
		});
		refused("parts in another order", &|p| p.parts.swap(1, 3));
		refused("a part fewer", &|p| {
			p.parts.pop();
		});
		refused("a part more", &|p| p.parts.push(proof.parts[0].clone()));
		refused("a value at the point", &|p| p.values[1] += F::ONE);
		// And a program of any one of them that is another.
		let [sender, receiver] = passed();
		let mut other = mixed_table(4, &[9]);
		other.program[9] ^= 1;
		let others = [sender, mixed_table(2, &[9]), receiver, other];
		assert!(!takes_all(&small(), &others, &proof));
	}

	#[test]
	#[should_panic(expected = "no table to prove")]
	fn argument_no_tables() {
		prove(&small(), &[], None, &mut Transcript::new(b"argument"));
	}

	#[test]
	fn argument_pack() {
		// Four words to an element, the first the lowest.
		let packed = pack(&[1, 2, 3, 4, 0xffff_ffff, 0, 0, 0x8000_0000]);
		assert_eq!(packed[0], F(1 | 2 << 32 | 3 << 64 | 4 << 96));
		assert_eq!(packed[1], F(0xffff_ffff | 1 << 127));
		assert!(pack(&[]).is_empty());
	}

	#[test]
	fn argument_next() {
		// The weights of a point, each moved to the row before: as a
		// table, and at a point by the two points alone.
		assert_eq!(next_at(&mut Field, &[], &[]), F::ONE);
		for variables in 1..6 {
			let at = elements(variables as u8, variables);
			let zeta = elements(variables as u8 + 50, variables);
			let table = next_table(&at);
			assert_eq!(
				next_at(&mut Field, &at, &zeta),
				evaluate(&table, &zeta),
				"{} variables",
				variables
			);
			// At a row, it is the weight of the row after: and of the
			// first row, at the last.
			let own = crate::multilinear::eq_table(&at);
			let rows = 1usize << variables;
			for row in 0..rows {
				assert_eq!(table[row], own[(row + 1) % rows]);
			}
		}
	}

	#[test]
	fn argument_constraints() {
		// Rows that are compressions, and smaller ones: nothing but
		// constraints. One row is a table with no variable for its
		// rows.
		for whole in [compressions(2), additions(1), additions(8)] {
			assert_eq!(whole.table().broken(), None);
			let (proof, prover) = whole.prove();
			assert!(whole.takes(&proof), "{} rows", whole.table().rows());
			assert!(proof.parts[0].muls.is_none() && proof.parts[0].bus.is_none());
			assert!(
				proof.parts[0].program_rounds.is_empty() && proof.parts[0].program_sums.is_empty()
			);
			// Whoever checks takes the same steps.
			let whole = std::slice::from_ref(&whole);
			assert_eq!(check_all(&small(), whole, &proof), (true, prover));
		}
	}

	#[test]
	fn argument_everything() {
		// A table that uses all that a circuit has.
		for rows in [2, 8] {
			let whole = mixed_table(rows, &[9]);
			assert_eq!(whole.table().broken(), None);
			assert!(balanced(&[whole.table()]));
			let (proof, prover) = whole.prove();
			assert!(whole.takes(&proof), "{} rows", rows);
			let part = &proof.parts[0];
			assert!(part.constraints.is_some() && part.muls.is_some() && part.bus.is_some());
			assert_eq!(
				(proof.parts[0].sums.len(), proof.parts[0].program_sums.len()),
				(128, 128)
			);
			assert_eq!(proof.values.len(), 2);
			let whole = std::slice::from_ref(&whole);
			assert_eq!(check_all(&small(), whole, &proof), (true, prover));
		}
	}

	#[test]
	fn argument_not_satisfied() {
		// Rows that do not satisfy the circuit are proven, and the
		// proof is refused: whichever kind of thing it is that is not
		// so.
		let whole = mixed_table(4, &[9]);
		// A constraint: a word that is to be a sum.
		let mut broken = mixed_table(4, &[9]);
		broken.words[16 + 6] ^= 1 << 13;
		assert!(matches!(
			broken.table().broken(),
			Some(Broken::Constraint { row: 1, .. })
		));
		assert!(!broken.takes(&broken.prove().0));
		// A multiplication: an element whose square the program has
		// not. The bus is still balanced, as the same element is sent
		// and received.
		let mut broken = mixed_table(4, &[9]);
		broken.words[32] ^= 1;
		assert!(matches!(
			broken.table().broken(),
			Some(Broken::Mul { row: 2, .. })
		));
		assert!(balanced(&[broken.table()]));
		assert!(!broken.takes(&broken.prove().0));
		// The bus: a row that sends under a number that nothing is
		// received under. Nothing else is broken.
		let broken = mixed_table(4, &[9, 9, 9, 8]);
		assert_eq!(broken.table().broken(), None);
		assert!(!balanced(&[broken.table()]));
		assert!(!broken.takes(&broken.prove().0));
		// And a proof of rows that do satisfy it is not a proof for
		// another public value, another program, or other rows' worth.
		let (proof, _) = whole.prove();
		assert!(whole.takes(&proof));
		let mut other = mixed_table(4, &[9]);
		other.public[0] = 8;
		assert!(!other.takes(&proof));
		let mut other = mixed_table(4, &[9]);
		other.program[5] ^= 1;
		assert!(!other.takes(&proof));
		assert!(!mixed_table(8, &[9]).takes(&proof));
	}

	#[test]
	fn argument_altered() {
		// Nothing of a proof can be other than it is.
		let whole = mixed_table(4, &[9]);
		let (proof, _) = whole.prove();
		assert!(whole.takes(&proof));
		let refused = |what: &str, alter: &dyn Fn(&mut Proof)| {
			let mut altered = proof.clone();
			alter(&mut altered);
			assert!(!whole.takes(&altered), "{}", what);
		};
		refused("the root", &|p| p.root[0] ^= 1);
		for side in 0..3 {
			refused("a side of the constraints", &|p| {
				p.parts[0].constraints.as_mut().unwrap().ends[side] += F::ONE
			});
			refused("a side of the multiplications", &|p| {
				p.parts[0].muls.as_mut().unwrap().ends[side] += F::ONE
			});
		}
		for at in 0..proof.parts[0].constraints.as_ref().unwrap().rounds.len() {
			refused("a round of the constraints", &|p| {
				p.parts[0].constraints.as_mut().unwrap().rounds[at][0] += F::ONE
			});
		}
		for at in 0..proof.parts[0].muls.as_ref().unwrap().rounds.len() {
			refused("a round of the multiplications", &|p| {
				p.parts[0].muls.as_mut().unwrap().rounds[at][1] += F::ONE
			});
		}
		refused("a product", &|p| {
			p.parts[0].bus.as_mut().unwrap().products[0] += F::ONE
		});
		refused("both products", &|p| {
			let bus = p.parts[0].bus.as_mut().unwrap();
			bus.products[0] += F::ONE;
			bus.products[1] += F::ONE;
		});
		refused("an end of the bus", &|p| {
			p.parts[0].bus.as_mut().unwrap().levels[1].ends[1][0] += F::ONE
		});
		for at in 0..proof.parts[0].row_rounds.len() {
			refused("a round of the rows", &|p| {
				p.parts[0].row_rounds[at][0] += F::ONE
			});
		}
		for at in 0..proof.parts[0].row_ends.len() {
			refused("a sum over a row", &|p| p.parts[0].row_ends[at] += F::ONE);
		}
		for at in 0..proof.parts[0].bit_rounds.len() {
			refused("a round of the bits", &|p| {
				p.parts[0].bit_rounds[at][1] += F::ONE
			});
		}
		refused("the bits' value", &|p| p.parts[0].bit_end += F::ONE);
		for at in 0..proof.parts[0].program_rounds.len() {
			refused("a round of the program", &|p| {
				p.parts[0].program_rounds[at][0] += F::ONE
			});
		}
		refused("the program's value", &|p| p.parts[0].program_end += F::ONE);
		for at in [0, 1, 64, 127] {
			refused("a sum", &|p| p.parts[0].sums[at] += F::ONE);
			refused("a sum of the program", &|p| {
				p.parts[0].program_sums[at] += F::ONE
			});
		}
		refused("two sums", &|p| {
			p.parts[0].sums[3] += F(9);
			p.parts[0].sums[4] += F(9);
		});
		for at in 0..proof.point_rounds.len() {
			refused("a round to the point", &|p| p.point_rounds[at][0] += F::ONE);
		}
		refused("the rows' value", &|p| p.values[0] += F::ONE);
		refused("the program's value at the point", &|p| {
			p.values[1] += F::ONE
		});
		refused("the opening", &|p| p.opening.last[0] += F::ONE);
	}

	#[test]
	fn argument_fuzz() {
		// Proofs that are taken, as bytes, and a great many things that
		// are nearly one of them: a bit turned, bytes made others, cut
		// short, made longer, the end of another put after. Nothing
		// that is read as a proof and is not the very proof that was
		// made is taken: for the tables it was made of, or for any of
		// the others here. And nothing brings whoever checks to a stop.
		let [sender, receiver] = passed();
		let sets: Vec<Vec<Whole>> = vec![
			vec![mixed_table(4, &[9])],
			vec![sender, mixed_table(2, &[9]), receiver, mixed_table(4, &[9])],
			vec![compressions(2)],
			vec![additions(2), mixed_table(4, &[9]), compressions(1)],
		];
		let made: Vec<Proof> = sets.iter().map(|set| prove_all(&small(), set).0).collect();
		let samples: Vec<Vec<u8>> = made.iter().map(crate::proven::to_bytes).collect();
		for (set, proof) in sets.iter().zip(&made) {
			assert!(takes_all(&small(), set, proof));
		}
		let taken = crate::testing::fuzz_decoder("argument::verify", &samples, 600, |bytes| {
			let proof = crate::proven::from_bytes(bytes)?;
			let mut any = None;
			for (set, sample) in sets.iter().zip(&samples) {
				if takes_all(&small(), set, &proof) {
					assert_eq!(bytes, &sample[..], "a proof that was not made is taken");
					any = Some(None);
				}
			}
			any
		});
		// (What was taken was a proof as it was made: which is tried
		// too, where what was to be changed was the same already.)
		let _ = taken;
		// And a proof is of what it was made of: with a bit of what is
		// stated turned, of the program or of what is public, it is
		// taken no more.
		let (tries, seed) = crate::testing::fuzz_params(200, 0xa26);
		let mut chance = crate::testing::Tries(seed | 1);
		let mut sets = sets;
		for n in 0..tries {
			let of = chance.under(sets.len());
			let table = chance.under(sets[of].len());
			let whole = &mut sets[of][table];
			let public = chance.under(2) == 0 && !whole.public.is_empty();
			let words = match public {
				true => &mut whole.public,
				false => &mut whole.program,
			};
			if words.is_empty() {
				continue;
			}
			let (at, bit) = (chance.under(words.len()), 1 << chance.under(32));
			words[at] ^= bit;
			let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
				takes_all(&small(), &sets[of], &made[of])
			}));
			assert!(
				matches!(taken, Ok(false)),
				"seed {} try {}: set {} table {} public {} word {} bit {:#x}: {:?}",
				seed,
				n,
				of,
				table,
				public,
				at,
				bit,
				taken.is_ok()
			);
			let whole = &mut sets[of][table];
			match public {
				true => whole.public[at] ^= bit,
				false => whole.program[at] ^= bit,
			}
		}
	}

	#[test]
	fn argument_shapes() {
		// A proof that is not of the shape that the circuit makes it
		// is refused, and not otherwise objected to.
		let whole = mixed_table(4, &[9]);
		let (proof, _) = whole.prove();
		let refused = |what: &str, alter: &dyn Fn(&mut Proof)| {
			let mut altered = proof.clone();
			alter(&mut altered);
			assert!(!whole.takes(&altered), "{}", what);
		};
		refused("no constraints", &|p| p.parts[0].constraints = None);
		refused("no multiplications", &|p| p.parts[0].muls = None);
		refused("no bus", &|p| p.parts[0].bus = None);
		refused("a sum over a row fewer", &|p| {
			p.parts[0].row_ends.pop();
		});
		refused("a sum over a row more", &|p| {
			p.parts[0].row_ends.push(F::ZERO)
		});
		refused("no rounds of the rows", &|p| p.parts[0].row_rounds.clear());
		refused("no rounds of the bits", &|p| p.parts[0].bit_rounds.clear());
		refused("no rounds of the program", &|p| {
			p.parts[0].program_rounds.clear()
		});
		refused("a sum fewer", &|p| {
			p.parts[0].sums.pop();
		});
		refused("no sums of the program", &|p| {
			p.parts[0].program_sums.clear()
		});
		refused("a value fewer", &|p| {
			p.values.pop();
		});
		refused("a value more", &|p| p.values.push(F::ZERO));
		refused("no values", &|p| p.values.clear());
		refused("a number more", &|p| p.nonces.push(0));
		refused("nothing", &|p| *p = Proof::default());

		// And of a circuit that has none of them, a proof that has.
		let plain = additions(2);
		let (plain_proof, _) = plain.prove();
		let refused = |what: &str, alter: &dyn Fn(&mut Proof)| {
			let mut altered = plain_proof.clone();
			alter(&mut altered);
			assert!(!plain.takes(&altered), "{}", what);
		};
		refused("multiplications", &|p| {
			p.parts[0].muls = proof.parts[0].muls.clone()
		});
		refused("a bus", &|p| p.parts[0].bus = proof.parts[0].bus.clone());
		refused("rounds of a program", &|p| {
			p.parts[0].program_rounds.push([F::ZERO; 2])
		});
		refused("a program's value", &|p| p.parts[0].program_end = F::ONE);
		refused("sums of a program", &|p| {
			p.parts[0].program_sums = proof.parts[0].program_sums.clone()
		});
	}

	#[test]
	fn argument_work() {
		// With work asked for the challenges that want it.
		let whole = [mixed_table(2, &[9])];
		let mut template = small();
		template.round_bits = 125;
		let (proof, _) = prove_all(&template, &whole);
		// One for the bus, and one for ring switching.
		assert_eq!(proof.nonces.len(), 2);
		assert!(takes_all(&template, &whole, &proof));
		for at in 0..2 {
			let mut altered = proof.clone();
			altered.nonces[at] ^= 1 << 50;
			assert!(!takes_all(&template, &whole, &altered));
			let mut without = proof.clone();
			without.nonces.remove(at);
			assert!(!takes_all(&template, &whole, &without));
		}
	}

	#[test]
	fn argument_nothing_to_check() {
		// A circuit that says nothing of its rows: they are committed
		// to and opened, and that is all.
		let whole = Whole {
			circuit: Circuit {
				log_cols: 3,
				..Circuit::default()
			},
			words: words(1, 32),
			program: Vec::new(),
			public: Vec::new(),
		};
		let (proof, _) = whole.prove();
		assert!(whole.takes(&proof));
		assert!(proof.parts[0].row_rounds.is_empty() && proof.parts[0].row_ends.is_empty());
		let mut altered = proof.clone();
		altered.parts[0].row_rounds.push([F::ZERO; 2]);
		assert!(!whole.takes(&altered));
	}

	#[test]
	#[should_panic(expected = "rows that are no power of two")]
	fn argument_rows() {
		additions(3).prove();
	}

	#[test]
	#[should_panic(expected = "a row of less than an element")]
	fn argument_narrow() {
		let whole = Whole {
			circuit: Circuit {
				log_cols: 1,
				..Circuit::default()
			},
			words: vec![0; 4],
			program: Vec::new(),
			public: Vec::new(),
		};
		whole.prove();
	}

	#[test]
	#[should_panic(expected = "no such program")]
	fn argument_program_odd() {
		let whole = Whole {
			circuit: Circuit {
				log_cols: 4,
				program_cols: 6,
				..Circuit::default()
			},
			words: vec![0; 32],
			program: vec![0; 12],
			public: Vec::new(),
		};
		whole.prove();
	}

	#[test]
	#[should_panic(expected = "a program, or none")]
	fn argument_program_missing() {
		let whole = mixed_table(2, &[9]);
		let mut transcript = Transcript::new(b"argument");
		prove(&small(), &[whole.table()], None, &mut transcript);
	}

	#[test]
	#[should_panic(expected = "a program, or none")]
	fn argument_verify_program_missing() {
		let whole = mixed_table(2, &[9]);
		let stated = [Stated::of(&whole.table())];
		let mut transcript = Transcript::new(b"argument");
		verify(&small(), &stated, None, &Proof::default(), &mut transcript);
	}

	#[test]
	#[should_panic(expected = "no program to commit to")]
	fn argument_no_program() {
		commit_programs(&small(), &[additions(1).table()]);
	}
}
