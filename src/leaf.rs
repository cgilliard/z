//! A block's proof as a leaf of the chain's proof: all of the block in
//! one proof, held together by its root ([`crate::items`]), of one of
//! a few sizes, and stating two hashes and no more. Or some of a
//! block: one that is more than a leaf holds is proven in parts, each
//! a leaf.
//!
//! # What it states
//!
//! How far the chain had come before the block, and how far it has
//! come with it ([`crate::reach`]): the hash of each. What a block's
//! proof begins from is then what the proof of the block before ends
//! with, and the two are joined as any two nodes are
//! ([`crate::node`]): so the proof of a chain is the proofs of its
//! blocks, joined one after another, and states where the chain began
//! and how far it has come.
//!
//! # What is in it
//!
//! The root's row; the signatures and their chains; the logic's items;
//! the things done to the tree of outputs; the text, the steps and the
//! mixing of the work of the header before; and the tables that do
//! their work, the ways up, the changes and the compressions. The
//! root sends the first registers of each thread and receives the
//! last, asks the signatures' table for its set, and receives what the
//! work mixed: so nothing is stated but by the root.
//!
//! A block with no signature has the same tables as one with some:
//! the signatures' are then of rows that are not in use, and the root
//! holds the logic to the set with nothing in it.
//!
//! # Sizes
//!
//! A proof that checks a proof goes by its shape: so a leaf is of one
//! of a few sizes ([`SIZES`]), each a number of rows for each table,
//! and a block is proven at the least that it fits. Each size is a
//! program of its own, and a step of its own.
//!
//! # A block in parts
//!
//! A block that no size holds is cut into runs of its items, in their
//! order, and each run is a leaf ([`leaves`]). The first is as a
//! whole block's: it has the root and the work, and begins from how
//! far the chain had come. But it does not end the block: it states
//! how far the block has come ([`crate::reach::Within`]) in the stead
//! of how far the chain has. Each run after is a **part**: a leaf
//! with no root and no work, whose one row of its own
//! ([`crate::items::Kind::Part`]) begins from how far the block had
//! come, and ends with how far it has: or, if it is the last, ends
//! the block as the root would have, and states how far the chain has
//! come with it.
//!
//! So the leaves of a block are joined end to end as the blocks of a
//! chain are, and by the same step: a chain's proof goes on by a leaf
//! at a time. Part way through a block it states what no header does,
//! and is no block's proof.
//!
//! A run ends wherever the leaf is full: between two transactions or
//! within one. What is in hand of a transaction is in the registers
//! that one part ends with and the next begins from, so a transaction
//! may have any number of inputs and outputs, as a block may have any
//! number of transactions. Each leaf has its own set of what is
//! signed, of the inputs of its own run.
//!
//! # Operations on names
//!
//! The operations on names ([`crate::name`]) have tables of their
//! own, and with them the things done to the tree of names. A part
//! has them, with every table of a payment's: so a run of a block's
//! items is a part's whatever is in it. A leaf that is rooted has
//! not: with those and the work's tables it would be more than the
//! step that takes it in has room to check. So a block that has an
//! operation is two leaves at the least: its items up to the first
//! operation, and the rest. What is kept of the tree of names goes
//! through every leaf, as what is kept of the tree of outputs does:
//! a leaf with no table that does anything to it leaves it as it
//! was.

use crate::argument::{self, Proof, Stated, Timed, commit_programs_of};
use crate::block;
use crate::chain::{reached, subsidy};
use crate::circuit::Circuit;
use crate::commit::Params as Commitment;
use crate::hash::Digest;
use crate::header::Header;
use crate::items::{Item, Kind, Parted, Rooted, parted, rooted};
use crate::logic::Refused;
use crate::names::{self, Names};
use crate::node;
use crate::outputs::Outputs;
use crate::payment::Transaction;
use crate::payments::{self, Filled, Going, Rows, public};
use crate::reach::{Reach, Within};
use crate::signed;
use crate::transcript::Transcript;
use crate::work::{self, Params, WINDOWS};
use crate::worked::Work;

/// What the transcript of a leaf's proof begins from.
const LABEL: &[u8] = b"tabminer: a block, rooted";

/// How many tables a leaf has that is rooted, and one that is a part:
/// which has none of the work's five, five for the operations on
/// names, and three for the inputs under policies.
pub const TABLES: usize = 15;
pub const PART_TABLES: usize = 18;

/// How many compressions the root's row asks for, and a part's row.
pub const ROOT_HASHES: usize = 19;
pub const PART_HASHES: usize = 18;

/// A size of leaf: whether it is rooted, and how many rows each table
/// has that is not always of one size, as a power of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
	/// Whether the leaf has the root and the work's tables: so that it
	/// is a block, or the first part of one. One that has not is a
	/// part that follows.
	pub rooted: bool,
	pub chains: usize,
	pub signed: usize,
	pub head: usize,
	pub input: usize,
	pub output: usize,
	pub done: usize,
	pub climbs: usize,
	pub changes: usize,
	pub compressions: usize,
	/// The rows of the tables of the operations on names, which a
	/// part has: of the commits, the reveals, the updates, the sweeps,
	/// and the things done to the tree of names. A leaf that is
	/// rooted has none of them, whatever this says.
	pub names: [usize; 5],
	/// The rows of the tables of the inputs under policies, which a
	/// part has: of those inputs, of their conditions, and of the
	/// conditions' keys. A leaf that is rooted has none of them
	/// either.
	pub policies: [usize; 3],
}

impl Size {
	/// How many rows a leaf of this size has of each table that goes
	/// by what a block has in it: none, of a table that it has not.
	pub fn room(&self) -> Rows {
		let names = match self.rooted {
			true => [0; 5],
			false => self.names.map(|rows| 1 << rows),
		};
		let policies = match self.rooted {
			true => [0; 3],
			false => self.policies.map(|rows| 1 << rows),
		};
		Rows {
			chains: 1 << self.chains,
			signed: 1 << self.signed,
			head: 1 << self.head,
			input: 1 << self.input,
			output: 1 << self.output,
			done: 1 << self.done,
			climbs: 1 << self.climbs,
			changes: 1 << self.changes,
			compressions: 1 << self.compressions,
			names,
			policies,
		}
	}
}

/// The sizes that a chain's leaves are of. Two that are rooted: for a
/// block that spends nothing, with what it is given paid out in an
/// output or two; and with room for fifteen inputs. And three of
/// parts, for what is left of a block that is more than those hold,
/// or has an operation on names: a small one, with no room for a
/// signature, for the commit and the reveals that a block may have,
/// some sweeps and a few outputs; one with room for 512 outputs and
/// no input; and one for fifteen inputs, and for updates of names,
/// which are signed as inputs are. Each part has room for inputs
/// under policies: the first two for two, with eight conditions that
/// no key signs for, and the ways up their two policies; and the
/// third for eight, with thirty-two conditions and the keys of four
/// that have as many as a condition may.
pub const SIZES: [Size; 5] = [
	Size {
		rooted: true,
		chains: 0,
		signed: 0,
		head: 1,
		input: 0,
		output: 2,
		done: 2,
		climbs: 0,
		changes: 8,
		compressions: 10,
		names: [0; 5],
		policies: [0; 3],
	},
	Size {
		rooted: true,
		chains: 14,
		signed: 4,
		head: 4,
		input: 4,
		output: 5,
		done: 6,
		climbs: 9,
		changes: 12,
		compressions: 16,
		names: [0; 5],
		policies: [0; 3],
	},
	Size {
		rooted: false,
		chains: 0,
		signed: 0,
		head: 2,
		input: 0,
		output: 3,
		done: 5,
		climbs: 3,
		changes: 11,
		compressions: 13,
		names: [0, 3, 0, 4, 3],
		policies: [1, 3, 0],
	},
	Size {
		rooted: false,
		chains: 0,
		signed: 0,
		head: 4,
		input: 0,
		output: 9,
		done: 9,
		climbs: 3,
		changes: 15,
		compressions: 16,
		names: [0, 3, 0, 4, 3],
		policies: [1, 3, 0],
	},
	Size {
		rooted: false,
		chains: 14,
		signed: 4,
		head: 4,
		input: 4,
		output: 5,
		done: 6,
		climbs: 9,
		changes: 12,
		compressions: 16,
		names: [0, 3, 3, 4, 4],
		policies: [3, 5, 7],
	},
];

/// The circuits of every table of a leaf, and the text's program.
pub struct Circuits {
	pub root: Item,
	/// The row of a part's own.
	pub part: Item,
	/// The operations on names: commits, reveals, updates and sweeps.
	/// And the things done to the tree of names.
	pub operations: [Item; 4],
	pub named: Item,
	/// The inputs under policies, their conditions, and the
	/// conditions' keys.
	pub policies: [Item; 3],
	pub payments: payments::Circuits,
	/// The signatures' table, as one that states nothing: its set is
	/// asked for by the root.
	pub signed: Circuit,
	pub block: block::Circuits,
	/// What the work goes by.
	pub work: Params,
}

impl Circuits {
	/// The circuits, for work of the kind that `work` says.
	pub fn new(work: &Params) -> Self {
		Self {
			root: Item::new(Kind::Root(*work)),
			part: Item::new(Kind::Part),
			operations: [Kind::Commit, Kind::Reveal, Kind::Update, Kind::Sweep].map(Item::new),
			named: Item::new(Kind::Named),
			policies: [Kind::Spend, Kind::Condition, Kind::Key].map(Item::new),
			payments: payments::Circuits::new(),
			signed: signed::circuit_of(crate::items::SIGNED, false),
			block: block::Circuits::new(work),
			work: *work,
		}
	}

	/// The circuits of the tables of a leaf of the size `size`, in
	/// their order: the root's first, or the part's own. A part has
	/// none of the work's, and has those of the operations on names.
	pub fn order(&self, size: &Size) -> Vec<&Circuit> {
		let (of, block) = (&self.payments, &self.block);
		let first = match size.rooted {
			true => &self.root.circuit,
			false => &self.part.circuit,
		};
		let mut order = vec![first, &of.chains, &self.signed];
		order.extend([&of.head, &of.input, &of.output].map(|item| &item.circuit));
		if !size.rooted {
			order.extend(self.operations.iter().map(|item| &item.circuit));
			order.extend(self.policies.iter().map(|item| &item.circuit));
		}
		order.push(&of.done.circuit);
		if !size.rooted {
			order.push(&self.named.circuit);
		}
		order.extend([&of.climbs, &of.changes]);
		if size.rooted {
			order.extend([
				&block.text,
				&block.text,
				&block.items,
				&block.steps,
				&block.mixing,
			]);
		}
		order.push(&of.compressions);
		order
	}

	/// How many rows each table of a leaf of the size `size` has, as a
	/// power of two, in their order.
	pub fn rows(&self, size: &Size) -> Vec<usize> {
		let log = |count: u32| count.next_power_of_two().trailing_zeros() as usize;
		let steps = 2 * self.work.reads * self.work.steps;
		let mut rows = vec![0, size.chains, size.signed];
		rows.extend([size.head, size.input, size.output]);
		if !size.rooted {
			rows.extend(&size.names[..4]);
			rows.extend(&size.policies);
		}
		rows.push(size.done);
		if !size.rooted {
			rows.push(size.names[4]);
		}
		rows.extend([size.climbs, size.changes]);
		if size.rooted {
			rows.extend([
				WINDOWS.trailing_zeros() as usize,
				self.work.log_cache as usize,
				log(2 * self.work.reads),
				log(steps),
				log(self.work.reads),
			]);
		}
		rows.push(size.compressions);
		rows
	}

	/// What is said of the tables of a leaf of the size `size`, to
	/// whoever checks its proof: when it states `said`, as the public
	/// values of its first table.
	pub fn stated<'a>(&'a self, size: &Size, said: &'a [u32]) -> Vec<Stated<'a>> {
		let tables = self.order(size).into_iter().zip(self.rows(size));
		tables
			.enumerate()
			.map(|(at, (circuit, rows))| Stated {
				circuit,
				rows,
				public: if at == 0 { said } else { &[] },
			})
			.collect()
	}

	/// The root of the commitment to the programs of a leaf of the size
	/// `size`, proven with `template`: which are the text's and the
	/// cache's, and go by the size. A part has no table with a
	/// program, and so none.
	pub fn programs(&self, template: &Commitment, size: &Size) -> Option<Digest> {
		if !size.rooted {
			return None;
		}
		let said = [0; 16];
		let programs = [&self.block.program[..], &self.block.cache[..]];
		Some(commit_programs_of(template, &self.stated(size, &said), &programs).root())
	}

	/// The kind of leaf that one of the size `size` is, for whoever
	/// wraps it ([`node::Nodes::wrap`]): `stated` is what is said of
	/// its tables, and `programs` the root of its programs, if it has
	/// any.
	pub fn kind<'a>(
		template: &'a Commitment,
		stated: &'a [Stated<'a>],
		programs: Option<Digest>,
	) -> node::Leaf<'a> {
		node::Leaf {
			template,
			stated,
			programs,
			state: Transcript::new(LABEL).state(),
		}
	}
}

/// A leaf, gathered: the rows of its tables, and what it states.
pub struct Leaf<'a> {
	pub tables: Vec<Filled<'a>>,
	/// The hashes of where it begins and where it ends: how far the
	/// chain had come, or the block; and how far the block has, or the
	/// chain with it.
	pub said: [Digest; 2],
}

/// The tables of the payments of `of`, as a leaf of the size `size`
/// has them, between its first table and its last: each of the rows
/// that the size says, at the least. For a part, with those of the
/// operations on names, and of what is done to the tree of names.
fn payments_of<'a>(
	circuits: &'a Circuits,
	size: &Size,
	of: &mut payments::Block,
) -> Vec<Filled<'a>> {
	let pay = &circuits.payments;
	of.signatures.at_least(size.signed);
	of.signatures.chains.at_least(size.chains);
	let mut climbs = of.logic.climbs.clone();
	climbs.append(&of.signatures.climbs);
	climbs.at_least(size.climbs);
	let mut changes = of.doing.changes.clone();
	changes.append(&of.signatures.changes);
	changes.append(&of.naming.changes);
	changes.at_least(size.changes);
	let item = |item: &'a Item, rows: &[crate::items::Values], least: usize| {
		Filled::new(&item.circuit, item.rows(rows, least))
	};
	let mut tables = vec![
		Filled::new(&pay.chains, of.signatures.chains.rows(&pay.chains)),
		Filled::new(&circuits.signed, of.signatures.rows(&circuits.signed)),
	];
	let rows = &of.logic.rows;
	tables.extend([
		item(&pay.head, &rows[0], size.head),
		item(&pay.input, &rows[1], size.input),
		item(&pay.output, &rows[2], size.output),
	]);
	if !size.rooted {
		let operations = circuits.operations.iter().zip(&rows[3..7]);
		let operations = operations.zip(size.names);
		tables.extend(operations.map(|((made, rows), least)| item(made, rows, least)));
		let policies = circuits.policies.iter().zip(&rows[7..]);
		let policies = policies.zip(size.policies);
		tables.extend(policies.map(|((made, rows), least)| item(made, rows, least)));
	}
	tables.push(item(&pay.done, &of.doing.rows, size.done));
	if !size.rooted {
		tables.push(item(&circuits.named, &of.naming.rows, size.names[4]));
	}
	tables.extend([
		Filled::new(&pay.climbs, climbs.rows(&pay.climbs)),
		Filled::new(&pay.changes, changes.rows(&pay.changes)),
	]);
	tables
}

/// Whether `of` has an item of a kind that a leaf of the size `size`
/// has no table for: which is then no leaf of that size.
fn strays(size: &Size, of: &payments::Block) -> bool {
	!of.rows().within(&Rows {
		chains: usize::MAX,
		signed: usize::MAX,
		done: usize::MAX,
		climbs: usize::MAX,
		changes: usize::MAX,
		compressions: usize::MAX,
		..size.room()
	})
}

/// Whether `tables` are those of a leaf of the size `size`: none of
/// more rows than the size has for it.
fn sized(circuits: &Circuits, size: &Size, tables: &[Filled]) -> bool {
	let rows = tables.iter().map(|table| table.stated().rows);
	rows.eq(circuits.rows(size))
}

/// The work of the header `before`, as a leaf that is rooted has it:
/// gathered, with what it mixed.
fn worked(circuits: &Circuits, before: &Header) -> (Work, Vec<u32>) {
	let mut worked = Work::new(circuits.work);
	let seed = work::seed(&before.work(), &before.nonce);
	let mix = worked.push(circuits.work.mask_at(before.height), &seed);
	(worked, mix.to_vec())
}

/// A leaf that is rooted, of the size `size`: of the run `of`, which
/// is the first of the block after the header `before`, when the
/// chain had come to `came`. With `more`, the block does not end with
/// it. There is none if the run is more than a leaf of that size
/// holds.
fn rooted_leaf<'a>(
	circuits: &'a Circuits,
	size: &Size,
	(came, before): (&Reach, &Header),
	(worked, mix): (Work, Vec<u32>),
	mut of: payments::Block,
	more: bool,
) -> Option<Leaf<'a>> {
	// The root, which holds all of it to how far the chain had come.
	let mut asked = of.asked_bare();
	asked.append(&worked.asked);
	let (last, kept) = (of.ends.logic[1], of.ends.kept[1]);
	// A leaf that is rooted has no table that does anything to the
	// tree of names: what is kept of it is as the chain had it.
	let named = of.ends.named[1];
	if strays(size, &of) || named != names::Kept::begin(came.names) {
		return None;
	}
	let rooted_of = Rooted {
		came,
		before,
		mix: &mix,
		last: &last,
		kept: &kept,
		named: &named,
		signed: of.signed(),
		more,
	};
	let (row, said) = rooted(&rooted_of, &circuits.work, &mut asked);
	// Each table, of the rows that the size says: at the least.
	let block = &circuits.block;
	asked.at_least(size.compressions);
	let mut root = Filled::new(&circuits.root.circuit, circuits.root.rows(&[row], 0));
	root.public = said;
	let mut text = Filled::new(&block.text, worked.text());
	text.program = &block.program;
	let mut cache = Filled::new(&block.text, worked.cache());
	cache.program = &block.cache;
	let mut tables = vec![root];
	tables.extend(payments_of(circuits, size, &mut of));
	tables.extend([
		text,
		cache,
		Filled::new(&block.items, worked.items(&block.items)),
		Filled::new(&block.steps, worked.steps(&block.steps)),
		Filled::new(&block.mixing, worked.mixing(&block.mixing)),
		Filled::new(
			&circuits.payments.compressions,
			asked.rows(&circuits.payments.compressions),
		),
	]);
	if !sized(circuits, size, &tables) {
		return None;
	}
	// Where it ends: how far the chain has come with the block, or
	// how far the block has.
	let tip = before.id();
	let end = match more {
		true => Within {
			registers: last,
			kept,
			named,
			tip,
		}
		.hash(),
		false => came.after(tip, last.next, kept.root, named.root).hash(),
	};
	let said = [came.hash(), end];
	debug_assert!(tables[0].public == public(&said));
	Some(Leaf { tables, said })
}

/// A leaf that is a part, of the size `size`: of the run `of`, which
/// is not the first of its block, when `tip` is the id of the header
/// before the block's. With `more`, the block does not end with it.
/// There is none if the run is more than a leaf of that size holds.
fn part_leaf<'a>(
	circuits: &'a Circuits,
	size: &Size,
	tip: &Digest,
	mut of: payments::Block,
	more: bool,
) -> Option<Leaf<'a>> {
	if strays(size, &of) {
		return None;
	}
	let mut asked = of.asked_bare();
	let ([first, last], [began, kept]) = (of.ends.logic, of.ends.kept);
	let named = of.ends.named;
	let parted_of = Parted {
		first: &first,
		began: &began,
		naming: &named[0],
		tip,
		last: &last,
		kept: &kept,
		named: &named[1],
		signed: of.signed(),
		more,
	};
	let (row, said) = parted(&parted_of, &mut asked);
	asked.at_least(size.compressions);
	let mut own = Filled::new(&circuits.part.circuit, circuits.part.rows(&[row], 0));
	own.public = said;
	let mut tables = vec![own];
	tables.extend(payments_of(circuits, size, &mut of));
	tables.push(Filled::new(
		&circuits.payments.compressions,
		asked.rows(&circuits.payments.compressions),
	));
	if !sized(circuits, size, &tables) {
		return None;
	}
	let within = |registers, kept, named| Within {
		registers,
		kept,
		named,
		tip: *tip,
	};
	let end = match more {
		true => within(last, kept, named[1]).hash(),
		false => Reach {
			height: last.height,
			next: last.next,
			outputs: kept.root,
			names: named[1].root,
			tip: *tip,
		}
		.hash(),
	};
	let said = [within(first, began, named[0]).hash(), end];
	debug_assert!(tables[0].public == public(&said));
	Some(Leaf { tables, said })
}

/// Gathers the block of `transactions` after the header `before`, when
/// the outputs before it are `outputs` and the names `names`, as one
/// leaf of the size `size`, which is a rooted one. There is none if the block is more
/// than a leaf of that size holds; and a block that is refused is not
/// gathered.
pub fn gather<'a>(
	circuits: &'a Circuits,
	size: &Size,
	(outputs, names): (&Outputs, &Names),
	before: &Header,
	transactions: &[Transaction],
) -> Result<Option<Leaf<'a>>, Refused> {
	assert!(size.rooted, "a part is not a block");
	let height = before.height.checked_add(1).ok_or(Refused::Height)?;
	let mut going = Going::begin(outputs, names, height, subsidy(height), transactions)?;
	let of = going.run(going.left())?;
	let came = reached(before, outputs, &names.root());
	let worked = worked(circuits, before);
	Ok(rooted_leaf(
		circuits,
		size,
		(&came, before),
		worked,
		of,
		false,
	))
}

/// Why a block has no leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
	/// The block is refused, by this rule.
	Refused(Refused),
	/// There is no size of leaf for it: none that is rooted, or an
	/// item that is more than a part of any size holds.
	TooLarge,
}

/// Where the runs of a block end, when `taken` is what each of its
/// items takes of each table, in their order: for each run, which of
/// `sizes` its leaf is of, and how many items it has. The first run's
/// leaf is rooted, and `rooted` is how many compressions such a leaf
/// asks for besides its items'; the others' are parts.
///
/// A block that a rooted size holds whole is one run, of the first
/// such size. Otherwise each run is of the size that takes the most
/// of the items that are left, and the first of those that take as
/// many. There is no telling where runs end if there is no rooted
/// size, or an item is more than a part of any size holds.
pub fn plan(sizes: &[Size], taken: &[Rows], rooted: usize) -> Option<Vec<(usize, usize)>> {
	// How many of `taken` a leaf of a size holds, with what it asks
	// for besides: none, if there is not room for that alone.
	let holds = |size: &Size, taken: &[Rows]| -> Option<usize> {
		let room = size.room();
		let mut sum = Rows {
			compressions: match size.rooted {
				true => rooted,
				false => PART_HASHES,
			},
			..Rows::default()
		};
		if !sum.within(&room) {
			return None;
		}
		let mut count = 0;
		for item in taken {
			sum += *item;
			if !sum.within(&room) {
				break;
			}
			count += 1;
		}
		Some(count)
	};
	let (mut runs, mut done) = (Vec::new(), 0);
	loop {
		let first = runs.is_empty();
		let left = &taken[done..];
		let mut best: Option<(usize, usize)> = None;
		for (at, size) in sizes.iter().enumerate() {
			let Some(count) = holds(size, left).filter(|_| size.rooted == first) else {
				continue;
			};
			if best.is_none_or(|(_, most)| count > most) {
				best = Some((at, count));
			}
			if first && count == left.len() {
				best = Some((at, count));
				break;
			}
		}
		let (at, count) = best?;
		// A part with nothing in it takes the block no further.
		if !first && count == 0 {
			return None;
		}
		runs.push((at, count));
		done += count;
		if done == taken.len() {
			return Some(runs);
		}
	}
}

/// A block as it is gone through for its leaves: one for each run of
/// its items ([`plan`]), made as it is asked for, so that no more of
/// the block's rows are in mind than one leaf's.
pub struct Leaves<'a, 'b> {
	circuits: &'a Circuits,
	sizes: &'b [Size],
	going: Going<'b>,
	before: &'b Header,
	came: Reach,
	runs: Vec<(usize, usize)>,
	/// How many leaves have been made.
	made: usize,
	/// The work of the header before, until the first leaf has it.
	worked: Option<(Work, Vec<u32>)>,
}

/// The block of `transactions` after the header `before`, when the
/// outputs before it are `outputs` and the names `names`, to be gone
/// through for its leaves, each of one of `sizes`. A block that is
/// refused has none.
pub fn leaves<'a, 'b>(
	circuits: &'a Circuits,
	sizes: &'b [Size],
	(outputs, names): (&'b Outputs, &'b Names),
	before: &'b Header,
	transactions: &'b [Transaction],
) -> Result<Leaves<'a, 'b>, Unfit> {
	let height = before.height.checked_add(1).ok_or(Refused::Height);
	let height = height.map_err(Unfit::Refused)?;
	let going = Going::begin(outputs, names, height, subsidy(height), transactions);
	let going = going.map_err(Unfit::Refused)?;
	let taken = going.taken().map_err(Unfit::Refused)?;
	let worked = worked(circuits, before);
	debug_assert!(worked.0.asked.len() == work_hashes(&circuits.work));
	let rooted = worked.0.asked.len() + ROOT_HASHES;
	let runs = plan(sizes, &taken, rooted).ok_or(Unfit::TooLarge)?;
	Ok(Leaves {
		circuits,
		sizes,
		going,
		before,
		came: reached(before, outputs, &names.root()),
		runs,
		made: 0,
		worked: Some(worked),
	})
}

impl<'a> Leaves<'a, '_> {
	/// For each leaf of the block, which of the sizes it is of, and
	/// how many items it has.
	pub fn runs(&self) -> &[(usize, usize)] {
		&self.runs
	}

	/// The next leaf of the block, and which of the sizes it is of:
	/// none, when all have been made.
	pub fn following(&mut self) -> Result<Option<(usize, Leaf<'a>)>, Unfit> {
		let Some((at, count)) = self.runs.get(self.made).copied() else {
			return Ok(None);
		};
		self.made += 1;
		let (size, more) = (&self.sizes[at], self.made < self.runs.len());
		let of = self.going.run(count).map_err(Unfit::Refused)?;
		let leaf = match self.worked.take() {
			Some(worked) => {
				let chain = (&self.came, self.before);
				rooted_leaf(self.circuits, size, chain, worked, of, more)
			}
			None => part_leaf(self.circuits, size, &self.before.id(), of, more),
		};
		// A run is no more than its leaf holds: that is how the runs
		// were told apart.
		leaf.map(|leaf| Some((at, leaf))).ok_or(Unfit::TooLarge)
	}
}

/// How many compressions the work of a header asks for: three for
/// each item that it reads, of which there are two to a read.
fn work_hashes(work: &Params) -> usize {
	6 * work.reads as usize
}

/// How many of `pooled`, from the first, a block after the header
/// `before` may have, for it to be of no more than `most` leaves, each
/// of one of `sizes`: when the outputs before it are `outputs` and
/// the names `names`, and `last` comes after them in it, if anything
/// does. The first is
/// counted though it is more than that by itself: a transaction that
/// is more than a miner would have in a block is in one alone.
///
/// The block of all of them is to be one that holds: whoever asks
/// has `last` make what all of `pooled` leave, with what a block is
/// given. What an item takes of a leaf does not go by its amount, so
/// the count is right for the block of fewer, whose last makes less.
pub fn room(
	circuits: &Circuits,
	sizes: &[Size],
	(outputs, names, before): (&Outputs, &Names, &Header),
	pooled: &[Transaction],
	last: Option<&Transaction>,
	most: usize,
) -> Result<usize, Unfit> {
	let height = before.height.checked_add(1).ok_or(Refused::Height);
	let height = height.map_err(Unfit::Refused)?;
	let all: Vec<Transaction> = pooled.iter().chain(last).cloned().collect();
	let going = Going::begin(outputs, names, height, subsidy(height), &all);
	let taken = going.map_err(Unfit::Refused)?.taken();
	let taken = taken.map_err(Unfit::Refused)?;
	let items = |transaction: &Transaction| {
		let inputs = transaction.inputs.len() + transaction.policies.len();
		1 + inputs + transaction.outputs.len() + transaction.operations.len()
	};
	let after = &taken[taken.len() - last.map_or(0, items)..];
	let rooted = work_hashes(&circuits.work) + ROOT_HASHES;
	let (mut count, mut held) = (0, 0);
	for transaction in pooled {
		held += items(transaction);
		let with: Vec<Rows> = taken[..held].iter().chain(after).copied().collect();
		let leaves = plan(sizes, &with, rooted).ok_or(Unfit::TooLarge)?.len();
		if leaves > most && count > 0 {
			break;
		}
		count += 1;
		if leaves > most {
			break;
		}
	}
	Ok(count)
}

/// The leaves that the block of `transactions` after the header
/// `before` would be of, when the outputs before it are `outputs` and
/// the names `names`: for each, which of `sizes` it is of.
pub fn planned(
	circuits: &Circuits,
	sizes: &[Size],
	(outputs, names, before): (&Outputs, &Names, &Header),
	transactions: &[Transaction],
) -> Result<Vec<usize>, Unfit> {
	let height = before.height.checked_add(1).ok_or(Refused::Height);
	let height = height.map_err(Unfit::Refused)?;
	let going = Going::begin(outputs, names, height, subsidy(height), transactions);
	let taken = going.map_err(Unfit::Refused)?.taken();
	let taken = taken.map_err(Unfit::Refused)?;
	let rooted = work_hashes(&circuits.work) + ROOT_HASHES;
	let runs = plan(sizes, &taken, rooted).ok_or(Unfit::TooLarge)?;
	Ok(runs.into_iter().map(|(size, _)| size).collect())
}

/// Proves `leaf`, which is of the size `size`, with a commitment made
/// as `template` says. How long each part took is put in `timed`.
pub fn prove(
	circuits: &Circuits,
	template: &Commitment,
	size: &Size,
	leaf: &Leaf,
	timed: &mut Vec<Timed>,
) -> Proof {
	let made: Vec<_> = leaf.tables.iter().map(Filled::table).collect();
	let said = public(&leaf.said);
	let stated = circuits.stated(size, &said);
	let programs = size.rooted.then(|| {
		let programs = [&circuits.block.program[..], &circuits.block.cache[..]];
		commit_programs_of(template, &stated, &programs)
	});
	let mut transcript = Transcript::new(LABEL);
	argument::prove_timed(template, &made, programs.as_ref(), &mut transcript, timed)
}

/// Whether `proof` is a proof of a leaf of the size `size` that states
/// `said`: when `programs` is the root of the programs of such a leaf
/// ([`Circuits::programs`]), if it has any.
pub fn verify(
	circuits: &Circuits,
	template: &Commitment,
	size: &Size,
	programs: Option<&Digest>,
	said: &[Digest; 2],
	proof: &Proof,
) -> bool {
	let said = public(said);
	let stated = circuits.stated(size, &said);
	let mut transcript = Transcript::new(LABEL);
	argument::verify(template, &stated, programs, proof, &mut transcript)
}

#[cfg(test)]
mod test {
	use crate::chain::{Chain, Network, reached, subsidy};
	use crate::circuit::{Table, balanced};
	use crate::commit::Params as Commitment;
	use crate::header::Header;
	use crate::leaf::{
		Circuits, PART_HASHES, PART_TABLES, ROOT_HASHES, SIZES, Size, TABLES, Unfit, gather,
		leaves, plan, planned, prove, room, verify,
	};
	use crate::logic::Refused;
	use crate::name::{Name, Op, Record};
	use crate::names::{self, Names};
	use crate::node::{Nodes, Said, Set};
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::payments::{Filled, Going, Rows};
	use crate::policy::{self, CONDITIONS, Condition, KEYS, Policy, SIGNERS, Shown, Spend};
	use crate::reach::{Reach, Within};
	use crate::signature::Secret;
	use crate::target::{Schedule, Target};
	use crate::work::{self, Params};
	use std::sync::OnceLock;
	use std::time::Instant;

	/// Work that is quick, and two sizes of leaf for it: one with no
	/// room for a signature, and one with room for an input.
	const SMALL: Params = Params {
		steps: 2,
		reads: 2,
		log_items: 6,
		log_most: 8,
		epoch: 10,
		log_cache: 6,
	};
	const LITTLE: Size = Size {
		rooted: true,
		chains: 0,
		signed: 0,
		head: 1,
		input: 0,
		output: 1,
		done: 1,
		climbs: 0,
		changes: 6,
		compressions: 7,
		names: [0; 5],
		policies: [0; 3],
	};
	const ROOM: Size = Size {
		rooted: true,
		chains: 11,
		signed: 0,
		head: 1,
		input: 0,
		output: 1,
		done: 2,
		climbs: 5,
		changes: 8,
		compressions: 10,
		names: [0; 5],
		policies: [0; 3],
	};

	fn network(work: Params) -> Network {
		Network {
			start: None,
			began: 1_000_000,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work,
		}
	}

	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 2))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	fn reward(height: u32) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(subsidy(height), height as u8)],
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A transaction that spends the outputs at the positions
	/// `spent`, each of `amount`, and makes one of all of it.
	fn spending(spent: &[u64], amount: u64) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|position| (commitment(&public.hash(), amount), *position))
			.collect();
		let outputs = vec![paid(amount * spent.len() as u64, 99)];
		let id = Transaction::id_of(&named, &outputs);
		let signature = key().sign(0, &id);
		let input = |position: &u64| Input {
			key: public,
			amount,
			position: *position,
			signature: signature.clone(),
		};
		Transaction {
			inputs: spent.iter().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A chain of `network` with two blocks, each of which takes what
	/// it is given: and its last header.
	fn chain(network: Network) -> (Chain, Header) {
		let mut chain = Chain::new(network);
		for height in 1..=2 {
			let time = network.began + 600 * u64::from(height);
			let mut block = chain.build(vec![reward(height)], time, [0; 32]).unwrap();
			assert!(chain.mine(&mut block.header, 0, 1 << 20));
			let id = chain.take_header(&block.header, time).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
		}
		let last = *chain.header(&chain.best()).unwrap();
		(chain, last)
	}

	fn circuits() -> &'static Circuits {
		static MADE: OnceLock<Circuits> = OnceLock::new();
		MADE.get_or_init(|| Circuits::new(&SMALL))
	}

	fn holds(tables: &[Filled]) -> bool {
		let tables: Vec<Table> = tables.iter().map(Filled::table).collect();
		kinds_hold(&tables);
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
	}

	/// What the bus of a leaf goes by, and does not itself check: a
	/// list is one element on it, each of its own under a power of a
	/// challenge, so that a list and the same list with nothing after it
	/// are one, and a list of nothing is no list. That is sound where
	/// the first word of every list that is something is the kind of
	/// work that it is ([`crate::ask`]), a single bit that is of one
	/// kind alone, and every list of a kind is as long as every other:
	/// which is held to here, of every list that the tables send and
	/// receive.
	fn kinds_hold(tables: &[Table]) {
		let mut lengths: std::collections::HashMap<u32, usize> = Default::default();
		for table in tables {
			let (sent, received) = table.traffic();
			for list in sent.iter().chain(&received) {
				let kind = list[0].0 as u32;
				assert!(
					kind.is_power_of_two() && kind <= crate::ask::KEYS,
					"a list that begins with no kind: {:?}",
					list
				);
				let length = *lengths.entry(kind).or_insert(list.len());
				assert_eq!(
					length,
					list.len(),
					"lists of the kind {} of two lengths",
					kind
				);
			}
		}
	}

	#[test]
	fn leaf_gathered() {
		// A block as a leaf, with signatures and with none: the same
		// tables, which hold, and of which only the root states
		// anything: how far the chain had come, and has.
		let circuits = circuits();
		let (chain, last) = chain(network(SMALL));
		let outputs = chain.outputs();
		let spends = vec![spending(&[0], subsidy(1)), reward(3)];
		for (transactions, size) in [(spends, ROOM), (vec![reward(3)], LITTLE)] {
			let leaf = gather(
				circuits,
				&size,
				(outputs, &Names::new()),
				&last,
				&transactions,
			)
			.unwrap()
			.unwrap();
			assert_eq!(leaf.tables.len(), TABLES);
			assert!(holds(&leaf.tables));
			let order = circuits.order(&size);
			assert!(
				leaf.tables
					.iter()
					.zip(order)
					.all(|(table, circuit)| std::ptr::eq(table.circuit, circuit))
			);
			let rows: Vec<usize> = leaf
				.tables
				.iter()
				.map(|table| table.stated().rows)
				.collect();
			assert_eq!(rows, circuits.rows(&size));
			assert!(leaf.tables[1..].iter().all(|table| table.public.is_empty()));
			// What it states is of the chain, by the outputs and the
			// header before, and of the block.
			let came = reached(&last, outputs, &Names::new().root());
			let mut after = outputs.clone();
			after.apply(3, subsidy(3), [0; 32], &transactions).unwrap();
			let reach = came.after(last.id(), after.next(), after.root(), came.names);
			assert_eq!(leaf.said, [came.hash(), reach.hash()]);
			assert_eq!((came.height, reach.height, reach.tip), (2, 3, last.id()));
			// It begins from what the header before states.
			assert_eq!(leaf.said[0], last.statement);
			// With the root stating another thing, they are not
			// balanced: nor without a table that has rows in use. The
			// signatures' chains say nothing where there are none.
			let mut made: Vec<Table> = leaf.tables.iter().map(Filled::table).collect();
			let other: Vec<u32> = leaf.tables[0].public.iter().map(|word| word ^ 1).collect();
			made[0].public = &other;
			assert!(!balanced(&made));
			made[0].public = &leaf.tables[0].public;
			let signed = transactions.len() == 2;
			for without in [12, 6, 1] {
				let removed = made.remove(without);
				assert_eq!(
					balanced(&made),
					without == 1 && !signed,
					"without {}",
					without
				);
				made.insert(without, removed);
			}
		}
	}

	#[test]
	fn leaf_sizes() {
		// A block that is more than a size holds is no leaf of that
		// size: and one that is refused is none of any.
		let circuits = circuits();
		let (chain, last) = chain(network(SMALL));
		let outputs = chain.outputs();
		let spends = vec![spending(&[0], subsidy(1)), reward(3)];
		let fits = |size: &Size, transactions: &[Transaction]| {
			gather(
				circuits,
				size,
				(outputs, &Names::new()),
				&last,
				transactions,
			)
			.map(|leaf| leaf.is_some())
		};
		assert_eq!(fits(&LITTLE, &spends), Ok(false));
		let tight = Size {
			compressions: 6,
			..LITTLE
		};
		assert_eq!(fits(&tight, &[reward(3)]), Ok(false));
		let mut more = reward(3);
		more.outputs[0].amount += 1;
		assert_eq!(fits(&LITTLE, &[more]), Err(Refused::Amounts));
		// The chain's own sizes: the first has no room for a
		// signature, and each has more than the one before.
		assert_eq!((SIZES[0].chains, SIZES[0].input), (0, 0));
		assert!(SIZES[1].compressions > SIZES[0].compressions && SIZES[1].chains >= 14);
		// Two are rooted, and three are parts: of which the first two
		// have no room for a signature either, and the third has as
		// much as the larger that is rooted.
		let rooted: Vec<bool> = SIZES.iter().map(|size| size.rooted).collect();
		assert_eq!(rooted, [true, true, false, false, false]);
		for small in [2, 3] {
			assert_eq!((SIZES[small].chains, SIZES[small].input), (0, 0));
		}
		assert_eq!((SIZES[2].room().output, SIZES[3].room().output), (8, 512));
		assert_eq!(
			Size {
				rooted: true,
				names: [0; 5],
				policies: [0; 3],
				..SIZES[4]
			},
			SIZES[1]
		);
		// A part has room for the commit and the reveals that a block
		// may have: and a leaf that is rooted has room for none,
		// whatever its size says.
		for part in &SIZES[2..] {
			let names = part.room().names;
			assert!(names[0] >= 1 && names[1] >= 5 && names[3] >= 16);
			assert!(names[4] >= names[1].min(8));
		}
		assert_eq!(SIZES[4].room().names[2], 8);
		let named = Size {
			names: [3; 5],
			policies: [0; 3],
			..SIZES[1]
		};
		assert_eq!(named.room().names, [0; 5]);
		// A part has none of the work's tables, and no program.
		let template = Commitment::proven(0, 2, 40);
		assert_eq!(circuits.order(&ROOM).len(), TABLES);
		let part = Size {
			rooted: false,
			..ROOM
		};
		assert_eq!(
			(circuits.order(&part).len(), circuits.rows(&part).len()),
			(PART_TABLES, PART_TABLES)
		);
		// It has the tables of the operations on names, after those
		// of a transaction's other items, and then those of the
		// inputs under policies; and of what is done to the tree of
		// names, after what is done to the outputs'.
		let order = circuits.order(&part);
		for (at, operation) in circuits.operations.iter().enumerate() {
			assert!(std::ptr::eq(order[6 + at], &operation.circuit));
		}
		for (at, policy) in circuits.policies.iter().enumerate() {
			assert!(std::ptr::eq(order[10 + at], &policy.circuit));
		}
		assert!(std::ptr::eq(order[14], &circuits.named.circuit));
		let part = Size {
			names: [1, 2, 3, 4, 5],
			policies: [6, 7, 8],
			..part
		};
		let rows = [1, 2, 3, 4, 6, 7, 8, part.done, 5];
		assert_eq!(circuits.rows(&part)[6..15], rows);
		assert!(std::ptr::eq(
			circuits.order(&part)[0],
			&circuits.part.circuit
		));
		assert!(circuits.programs(&template, &part).is_none());
		// What is said of a leaf's tables goes by its size, and the
		// root alone states anything.
		let said = [7u32; 16];
		let stated = circuits.stated(&ROOM, &said);
		assert_eq!(stated.len(), TABLES);
		assert_eq!((stated[0].public, stated[0].rows), (&said[..], 0));
		assert!(stated[1..].iter().all(|stated| stated.public.is_empty()));
		let _ = Outputs::new();
	}

	#[test]
	fn leaf_planned() {
		// Where the runs of a block end, by what its items take: a
		// rooted leaf first, and parts after.
		let size = |rooted: bool, output: usize, compressions: usize| Size {
			rooted,
			chains: 0,
			signed: 0,
			head: 2,
			input: 0,
			output,
			done: output,
			climbs: 0,
			changes: 10,
			compressions,
			names: [0; 5],
			policies: [0; 3],
		};
		let sizes = [
			size(true, 1, 7),
			size(true, 3, 8),
			size(false, 2, 8),
			size(false, 4, 7),
		];
		let head = Rows {
			head: 1,
			compressions: 1,
			..Rows::default()
		};
		let output = Rows {
			output: 1,
			done: 1,
			changes: 41,
			compressions: 20,
			..Rows::default()
		};
		// A block that a rooted size holds is one run, of the least
		// such size: with what the root and the work ask for counted.
		assert_eq!(
			plan(&sizes, &[head, output, output], 30),
			Some(vec![(0, 3)])
		);
		assert_eq!(
			plan(&sizes, &[head, output, output], 100),
			Some(vec![(1, 3)])
		);
		assert_eq!(plan(&sizes, &[], 30), Some(vec![(0, 0)]));
		// One that none holds: the rooted size that takes the most,
		// and then parts, each of the size that takes the most of
		// what is left, and the first of those that take as many.
		let mut block = vec![head];
		block.extend([output; 20]);
		let runs = plan(&sizes, &block, 30).unwrap();
		assert_eq!(runs, [(1, 9), (3, 5), (3, 5), (2, 2)]);
		assert_eq!(runs.iter().map(|run| run.1).sum::<usize>(), block.len());
		// Each run is no more than its leaf holds, with what the leaf
		// asks for besides: and one item more would be.
		let mut at = 0;
		for (number, (size, count)) in runs.iter().enumerate() {
			let over = if number == 0 { 30 } else { PART_HASHES };
			let sum = |items: &[Rows]| {
				let begin = Rows {
					compressions: over,
					..Rows::default()
				};
				items.iter().fold(begin, |sum, item| sum + *item)
			};
			let room = sizes[*size].room();
			assert!(sum(&block[at..at + count]).within(&room));
			let more = block.get(at..at + count + 1);
			assert!(more.is_none_or(|more| !sum(more).within(&room)));
			at += count;
		}
		// A rooted leaf may have nothing of the block in it, where
		// the first item is more than it holds: a part may not.
		let large = Rows {
			compressions: 200,
			..output
		};
		assert_eq!(
			plan(&sizes, &[large, output], 100),
			Some(vec![(0, 0), (2, 2)])
		);
		let larger = Rows {
			compressions: 300,
			..output
		};
		assert_eq!(plan(&sizes, &[larger, output], 100), None);
		assert_eq!(plan(&sizes, &[output, larger], 100), None);
		// With no rooted size, or none that has room for what the
		// root asks for, there is no first run: and with no size of
		// part, no second.
		assert_eq!(plan(&sizes[2..], &[head], 30), None);
		assert_eq!(plan(&sizes, &[head], 300), None);
		assert_eq!(plan(&sizes[..2], &block, 30), None);
		assert_eq!(plan(&sizes[..2], &block[..3], 30), Some(vec![(0, 3)]));
	}

	/// Sizes for a block in parts: a rooted one with room for one
	/// input, a part with as much, and a part with none, for outputs.
	const FIRST: Size = Size {
		compressions: 11,
		..ROOM
	};
	const SPENT: Size = Size {
		rooted: false,
		..FIRST
	};
	const MADE: Size = Size {
		rooted: false,
		chains: 0,
		signed: 0,
		head: 1,
		input: 0,
		output: 2,
		done: 2,
		climbs: 0,
		changes: 8,
		compressions: 9,
		names: [0; 5],
		policies: [0; 3],
	};

	/// A transaction that spends the outputs at the positions `spent`,
	/// each of `amount`, and makes `outputs` outputs of it.
	fn split(spent: &[u64], amount: u64, outputs: usize) -> Transaction {
		let public = key().public();
		let named: Vec<_> = spent
			.iter()
			.map(|position| (commitment(&public.hash(), amount), *position))
			.collect();
		let all = amount * spent.len() as u64;
		let mut made: Vec<Output> = (1..outputs as u64).map(|at| paid(at, at as u8)).collect();
		let rest = all - made.iter().map(|output| output.amount).sum::<u64>();
		made.push(paid(rest, 0));
		let id = Transaction::id_of(&named, &made);
		let signature = key().sign(0, &id);
		let input = |position: &u64| Input {
			key: public,
			amount,
			position: *position,
			signature: signature.clone(),
		};
		Transaction {
			inputs: spent.iter().map(input).collect(),
			outputs: made,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	#[test]
	fn leaf_parts() {
		// A block that no leaf holds, as three: a transaction of two
		// inputs and five outputs, which the first leaf has the head
		// and an input of, the second the other input and two
		// outputs, and the third the rest, with the transaction that
		// takes what the block is given.
		let circuits = circuits();
		let (chain, last) = chain(network(SMALL));
		let outputs = chain.outputs();
		let unnamed = Names::new();
		let block = vec![split(&[0, 1], subsidy(1), 5), reward(3)];
		let sizes = [LITTLE, FIRST, MADE, SPENT];
		let mut going = leaves(circuits, &sizes, (outputs, &unnamed), &last, &block).unwrap();
		assert_eq!(going.runs(), [(1, 2), (3, 3), (2, 5)]);
		let mut made = Vec::new();
		while let Some((at, leaf)) = going.following().unwrap() {
			// Each holds by itself, and is of its size: a rooted leaf
			// first, and parts after, which have no table of the work.
			let size = &sizes[at];
			assert_eq!(size.rooted, made.is_empty());
			let tables = if size.rooted { TABLES } else { PART_TABLES };
			assert_eq!(leaf.tables.len(), tables);
			assert!(holds(&leaf.tables), "leaf {}", made.len());
			let order = circuits.order(size);
			let ordered = leaf.tables.iter().zip(order);
			assert!(
				ordered
					.into_iter()
					.all(|(table, circuit)| std::ptr::eq(table.circuit, circuit))
			);
			let rows: Vec<usize> = leaf
				.tables
				.iter()
				.map(|table| table.stated().rows)
				.collect();
			assert_eq!(rows, circuits.rows(size));
			assert!(leaf.tables[1..].iter().all(|table| table.public.is_empty()));
			// Stating another thing, it is not balanced.
			let mut tables: Vec<Table> = leaf.tables.iter().map(Filled::table).collect();
			let other: Vec<u32> = leaf.tables[0].public.iter().map(|word| word ^ 1).collect();
			tables[0].public = &other;
			assert!(!balanced(&tables));
			made.push(leaf.said);
		}
		assert!(going.following().unwrap().is_none());
		// The first begins from how far the chain had come, which the
		// header before states; each after begins where the one
		// before ended; and the last ends with how far the chain has
		// come with the block.
		let came = reached(&last, outputs, &Names::new().root());
		let mut after = outputs.clone();
		after.apply(3, subsidy(3), [0; 32], &block).unwrap();
		let reach = came.after(last.id(), after.next(), after.root(), came.names);
		assert_eq!((made[0][0], last.statement), (came.hash(), came.hash()));
		assert_eq!((made[0][1], made[1][1]), (made[1][0], made[2][0]));
		assert_eq!(made[2][1], reach.hash());
		// Between, it is how far the block has come: the registers
		// with a transaction in hand, what is kept of the tree, and
		// the header before.
		let mut through = Going::begin(outputs, &unnamed, 3, subsidy(3), &block).unwrap();
		for (count, end) in [(2, made[0][1]), (3, made[1][1])] {
			through.run(count).unwrap();
			let (registers, kept) = through.came_to();
			assert!(!registers.whole());
			let within = Within {
				registers,
				kept,
				named: names::Kept::begin(came.names),
				tip: last.id(),
			};
			assert_eq!(within.hash(), end);
		}
		// Where a size holds all of it, the block is one leaf: which
		// states what the three do, end to end.
		let whole = Size {
			signed: 1,
			input: 1,
			output: 3,
			done: 4,
			chains: 12,
			climbs: 6,
			changes: 9,
			compressions: 12,
			..FIRST
		};
		let sizes = [LITTLE, whole, MADE, SPENT];
		let mut going = leaves(circuits, &sizes, (outputs, &unnamed), &last, &block).unwrap();
		assert_eq!(going.runs(), [(1, 10)]);
		let (_, leaf) = going.following().unwrap().unwrap();
		assert_eq!(leaf.said, [came.hash(), reach.hash()]);
		// With no part that has room for an input, there is no leaf
		// for the second: and a block that is refused has no leaves.
		let sizes = [LITTLE, FIRST, MADE];
		let none = leaves(circuits, &sizes, (outputs, &unnamed), &last, &block);
		assert_eq!(none.err(), Some(Unfit::TooLarge));
		let mut more = block.clone();
		more[1].outputs[0].amount += 1;
		let sizes = [LITTLE, FIRST, MADE, SPENT];
		let refused = leaves(circuits, &sizes, (outputs, &unnamed), &last, &more);
		assert_eq!(refused.err(), Some(Unfit::Refused(Refused::Amounts)));
		// What the root and a part ask for besides their items' is as
		// it is counted.
		assert_eq!((ROOT_HASHES, PART_HASHES), (19, 18));
	}

	#[test]
	fn leaf_room() {
		// How many transactions a miner is to put in a block, for its
		// proof to be of no more than so many leaves: with the one
		// that pays the miner after them.
		let circuits = circuits();
		let (chain, last) = chain(network(SMALL));
		let none = Names::new();
		let chain = (chain.outputs(), &none, &last);
		let sizes = [LITTLE, FIRST, MADE, SPENT];
		let pooled = [spending(&[0], subsidy(1)), spending(&[1], subsidy(2))];
		let reward = reward(3);
		let held = |pooled: &[Transaction], most: usize| {
			room(circuits, &sizes, chain, pooled, Some(&reward), most)
		};
		// One of them and the reward are one leaf, which has room for
		// an input: both are two. So as many as the leaves allow.
		assert_eq!(held(&pooled, 2), Ok(2));
		assert_eq!(held(&pooled, 9), Ok(2));
		assert_eq!(held(&pooled, 1), Ok(1));
		assert_eq!(held(&pooled[..1], 1), Ok(1));
		assert_eq!(held(&[], 1), Ok(0));
		for (count, leaves) in [(1, 1), (2, 2)] {
			let block = [&pooled[..count], std::slice::from_ref(&reward)].concat();
			let going = leaves_of(circuits, &sizes, chain, &block);
			assert_eq!(going, leaves, "{} transactions", count);
			// And of which sizes those leaves are: the first that is
			// rooted and has room for an input, and the part that
			// has.
			let sizes = planned(circuits, &sizes, chain, &block);
			assert_eq!(sizes, Ok([1, 3][..leaves].to_vec()));
		}
		// The first is counted though it is more by itself: here a
		// transaction of three leaves, where one is allowed. Nothing
		// is with it then.
		let large = [split(&[0, 1], subsidy(1), 5)];
		assert_eq!(
			leaves_of(circuits, &sizes, chain, &[large[0].clone(), reward.clone()]),
			3
		);
		assert_eq!(held(&large, 1), Ok(1));
		assert_eq!(held(&large, 3), Ok(1));
		// Transactions that do not hold together, with that reward,
		// are of no block, and nothing is said of them.
		let twice = [pooled[0].clone(), pooled[0].clone()];
		assert_eq!(held(&twice, 2), Err(Unfit::Refused(Refused::NotThere)));
		let refused = planned(circuits, &sizes, chain, &twice);
		assert_eq!(refused, Err(Unfit::Refused(Refused::NotThere)));
		let unpaid = room(circuits, &sizes, chain, &pooled, None, 2);
		assert_eq!(unpaid, Err(Unfit::Refused(Refused::Amounts)));
	}

	#[test]
	fn leaf_swept() {
		// What a miner goes by, to sweep commitments to names that
		// are past their time at no cost: the leaves that a block is
		// of, with them and without, in the sizes that a chain has.
		let circuits = circuits();
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		let naming = |height: u32, operations: Vec<Op>| Transaction {
			operations,
			..reward(height)
		};
		let commit = |salt: u8| Op::Commit {
			commit: [salt; 32],
			memo: [0; 20],
		};
		for height in 1..=16 {
			let block = [naming(height, vec![commit(height as u8)])];
			let given = subsidy(height);
			outputs
				.apply_with(&mut names, height, given, [0; 32], &block)
				.unwrap();
		}
		let before = header(&outputs, &names, 400);
		let found = outputs.expired(401, 16);
		assert_eq!(found.len(), 16);
		let sweeps = |count: usize| -> Vec<Op> {
			let sweep = |position: &u64| Op::Sweep {
				position: *position,
			};
			found[..count].iter().map(sweep).collect()
		};
		let of = |operations: Vec<Op>| {
			let block = [naming(401, operations)];
			planned(circuits, &SIZES, (&outputs, &names, &before), &block)
		};
		// A block that pays its miner and no more is one leaf: and a
		// sweep in it would make it two, the second the small part.
		assert_eq!(of(Vec::new()), Ok(vec![0]));
		assert_eq!(of(sweeps(1)), Ok(vec![0, 2]));
		// A block with a commit has that part: and sixteen sweeps
		// with it are of the same leaves.
		assert_eq!(of(vec![commit(99)]), Ok(vec![0, 2]));
		let with = [vec![commit(99)], sweeps(16)].concat();
		assert_eq!(of(with), Ok(vec![0, 2]));
		// One that is not past its time is of no block.
		let early = planned(
			circuits,
			&SIZES,
			(&outputs, &names, &header(&outputs, &names, 288)),
			&[naming(289, sweeps(1))],
		);
		assert_eq!(early, Err(Unfit::Refused(Refused::Window)));
	}

	/// How many leaves the block of `block` is, after `chain`.
	fn leaves_of(
		circuits: &Circuits,
		sizes: &[Size],
		chain: (&Outputs, &Names, &Header),
		block: &[Transaction],
	) -> usize {
		let going = leaves(circuits, sizes, (chain.0, chain.1), chain.2, block).unwrap();
		going.runs().len()
	}

	/// A header that states how far a chain has come with the outputs
	/// `outputs` and the names `names`, at the height `height`: and was
	/// worked.
	fn header(outputs: &Outputs, names: &Names, height: u32) -> Header {
		let mut header = Header {
			before: [7; 32],
			height,
			time: 1_800_000_000,
			body: [2; 32],
			state: [3; 32],
			statement: [0; 32],
			aux: [5; 32],
			mix: [0; 32],
			nonce: [6; 32],
		};
		header.statement = reached(&header, outputs, &names.root()).hash();
		let seed = work::seed(&header.work(), &header.nonce);
		let mix = work::mixing(SMALL.reads, SMALL.mask_at(height), &seed, |index| {
			work::item(&SMALL, index)
		});
		header.mix = work::ended(&mix, &seed).mix;
		header
	}

	fn record(name: &str, owner: [u8; 32]) -> Record {
		Record {
			name: Name::new(name).unwrap(),
			owner,
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn leaf_named() {
		// A block with one of each operation on names, as two leaves:
		// the first rooted, of the items before the first operation,
		// and the second a part, of the operations and what is after
		// them.
		let circuits = circuits();
		let owner = key().public().hash();
		let (alice, bob) = (record("alice", [1; 32]), record("bob", [2; 32]));
		let (carol, later) = (
			record("carol", owner),
			record("carol", [9; 32]).with_serial(1),
		);
		let (salt, memo) = ([8; 32], [6; 20]);
		// The chain before it: an output to spend, a commitment that
		// is past its time and one that is not, and a name.
		let (mut outputs, mut names) = (Outputs::new(), Names::new());
		names.put(carol);
		let given = |height: u32, commit: [u8; 32]| Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(subsidy(height), height as u8)],
			operations: vec![Op::Commit { commit, memo }],
			..Transaction::default()
		};
		for (height, record) in [(1, bob), (294, alice)] {
			let block = [given(height, record.commit(&salt))];
			let subsidy = subsidy(height);
			outputs
				.apply_with(&mut names, height, subsidy, [0; 32], &block)
				.unwrap();
		}
		let last = header(&outputs, &names, 299);
		// The block: a transaction that spends, makes an output, and
		// has the four; and one that takes what the block is given.
		let operations = vec![
			Op::Commit {
				commit: record("dave", [5; 32]).commit(&salt),
				memo,
			},
			Op::Reveal {
				record: alice,
				salt,
				position: 3,
			},
			Op::Update {
				record: later,
				was: carol.hash(),
				key: key().public(),
				signature: key().sign(1, &later.to_sign(&carol.hash())),
			},
			Op::Sweep { position: 1 },
		];
		let made = vec![paid(subsidy(1), 9)];
		let spent = [(commitment(&owner, subsidy(1)), 0u64)];
		let id = Transaction::id_with(&spent, &made, &operations);
		let naming = Transaction {
			inputs: vec![Input {
				key: key().public(),
				amount: subsidy(1),
				position: 0,
				signature: key().sign(0, &id),
			}],
			outputs: made,
			operations,
			..Transaction::default()
		};
		let block = vec![naming, reward(300)];
		let (mut after, mut named) = (outputs.clone(), names.clone());
		after
			.apply_with(&mut named, 300, subsidy(300), [0; 32], &block)
			.unwrap();
		assert_ne!(named.root(), names.root());
		// A part with room for one signature and the four, and one
		// with none for a signature, and so for no update.
		let all = Size {
			rooted: false,
			changes: 9,
			compressions: 12,
			names: [0, 1, 1, 1, 2],
			policies: [0; 3],
			..FIRST
		};
		let few = Size {
			names: [0, 1, 0, 1, 1],
			policies: [0; 3],
			..MADE
		};
		let sizes = [LITTLE, FIRST, few, all];
		let mut going = leaves(circuits, &sizes, (&outputs, &names), &last, &block).unwrap();
		assert_eq!(going.runs(), [(1, 3), (3, 6)]);
		let mut made = Vec::new();
		while let Some((at, leaf)) = going.following().unwrap() {
			let size = &sizes[at];
			let tables = if size.rooted { TABLES } else { PART_TABLES };
			assert_eq!(leaf.tables.len(), tables);
			assert!(holds(&leaf.tables), "leaf {}", made.len());
			let order = circuits.order(size);
			let ordered = leaf.tables.iter().zip(order);
			assert!(
				ordered
					.into_iter()
					.all(|(table, circuit)| std::ptr::eq(table.circuit, circuit))
			);
			let rows: Vec<usize> = leaf
				.tables
				.iter()
				.map(|table| table.stated().rows)
				.collect();
			assert_eq!(rows, circuits.rows(size));
			made.push(leaf.said);
		}
		// The first begins from how far the chain had come, with its
		// names; and ends with how far the block has come, the tree
		// of names as it was. The second begins there, and ends with
		// how far the chain has come: with the names as the block
		// leaves them.
		let came = reached(&last, &outputs, &names.root());
		assert_eq!((made[0][0], last.statement), (came.hash(), came.hash()));
		let mut through = Going::begin(&outputs, &names, 300, subsidy(300), &block).unwrap();
		through.run(3).unwrap();
		let (registers, kept) = through.came_to();
		let within = Within {
			registers,
			kept,
			named: names::Kept::begin(names.root()),
			tip: last.id(),
		};
		assert_eq!(through.named(), within.named);
		assert_eq!((made[0][1], made[1][0]), (within.hash(), within.hash()));
		let reach = Reach {
			height: 300,
			next: after.next(),
			outputs: after.root(),
			names: named.root(),
			tip: last.id(),
		};
		assert_eq!(made[1][1], reach.hash());
		through.run(6).unwrap();
		assert_eq!(through.named().root, named.root());
		assert_eq!(through.named().number, 2);
		// A leaf that is rooted has none of an operation, whatever its
		// size: and with no part that has room for the update, there
		// is no leaf for it.
		let whole = Size {
			rooted: true,
			done: 4,
			..all
		};
		let gathered = gather(circuits, &whole, (&outputs, &names), &last, &block);
		assert!(gathered.unwrap().is_none());
		let sizes = [LITTLE, FIRST, few];
		let none = leaves(circuits, &sizes, (&outputs, &names), &last, &block);
		assert_eq!(none.err(), Some(Unfit::TooLarge));
		// And a block whose operations the names refuse has no leaves.
		let sizes = [LITTLE, FIRST, few, all];
		let mut names_taken = names.clone();
		names_taken.put(alice);
		let refused = leaves(circuits, &sizes, (&outputs, &names_taken), &last, &block);
		assert_eq!(refused.err(), Some(Unfit::Refused(Refused::Taken)));
	}

	/// What is shown for the input under a policy of a number, in a
	/// transaction of an id whose covered outputs have a hash.
	type Showing<'a> = &'a dyn Fn(usize, &[u8; 32], &[u8; 32]) -> Vec<Shown>;

	/// A transaction that spends by `spends` and makes `made`, of
	/// which the first `covered` are covered: with what `shown` gives
	/// each input under a policy, for the transaction's id and the
	/// hash of its covered outputs.
	fn under(spends: Vec<Spend>, made: Vec<Output>, covered: u32, shown: Showing) -> Transaction {
		let mut transaction = Transaction {
			outputs: made,
			policies: spends,
			covered,
			..Transaction::default()
		};
		let (id, cover) = (transaction.id(), transaction.cover());
		for (at, spend) in transaction.policies.iter_mut().enumerate() {
			spend.shown = shown(at, &id, &cover);
		}
		transaction
	}

	#[test]
	fn leaf_policies() {
		// A block with inputs under policies, as two leaves: the
		// first rooted, of the items before the first such input, and
		// the second a part, of those inputs, with their conditions
		// and their keys, and of what is after them.
		let circuits = circuits();
		let other = Secret::new(&[7; 32], 1);
		let keys = vec![key().public().hash(), other.public().hash()];
		let opens = [9; 32];
		let multi = Policy(vec![
			vec![Condition::After(900)],
			vec![Condition::Signed { by: 1, keys }, Condition::Older(1)],
		]);
		// (Neither is held to the outputs, by a covenant or as a
		// channel's: such an input is to be the only one under a policy
		// of its transaction.)
		let to = paid(700, 8);
		let swap = Policy(vec![vec![
			Condition::Lock(policy::lock(&opens)),
			Condition::After(2),
		]]);
		// The chain before it: an output to spend by its key, and one
		// under each policy.
		let (mut outputs, names) = (Outputs::new(), Names::new());
		let to_root = |policy: &Policy, amount: u64| Output {
			key: policy.root(),
			amount,
			memo: [1; 20],
		};
		let second = Transaction {
			outputs: vec![to_root(&multi, 1000), to_root(&swap, subsidy(2) - 1000)],
			..Transaction::default()
		};
		outputs.apply(1, subsidy(1), [0; 32], &[reward(1)]).unwrap();
		outputs.apply(2, subsidy(2), [0; 32], &[second]).unwrap();
		let last = header(&outputs, &names, 2);
		// The block: a transaction with an input by a key and one
		// under each policy, whose first output is covered; and one
		// that takes what the block is given.
		let spends = vec![
			Spend::of(&multi, 1, 1000, 1).unwrap(),
			Spend::of(&swap, 0, subsidy(2) - 1000, 2).unwrap(),
		];
		let all = subsidy(1) + subsidy(2);
		let made = vec![to, paid(all - 700, 9)];
		let shown = |at: usize, id: &[u8; 32], _: &[u8; 32]| match at {
			0 => {
				let signers = vec![None, Some((other.public(), other.sign(0, id)))];
				vec![Shown::Signers(signers), Shown::Nothing]
			}
			_ => vec![Shown::Opened(opens), Shown::Nothing],
		};
		let mut spending = under(spends, made, 1, &shown);
		let spent = [
			(commitment(&key().public().hash(), subsidy(1)), 0u64),
			(spending.policies[0].commitment(), 1),
			(spending.policies[1].commitment(), 2),
		];
		let id = Transaction::id_under(&spent, 2, &spending.outputs, 1, &[]);
		spending.inputs = vec![Input {
			key: key().public(),
			amount: subsidy(1),
			position: 0,
			signature: key().sign(0, &id),
		}];
		assert_eq!(spending.id(), id);
		for (at, spend) in spending.policies.iter_mut().enumerate() {
			spend.shown = shown(at, &id, &[0; 32]);
		}
		assert!(spending.signed());
		let block = vec![spending, reward(3)];
		let mut after = outputs.clone();
		after.apply(3, subsidy(3), [0; 32], &block).unwrap();
		// A part with room for a signature, and for two inputs under
		// policies with four conditions and two keys.
		let part = Size {
			rooted: false,
			head: 1,
			output: 2,
			done: 3,
			climbs: 5,
			changes: 9,
			compressions: 12,
			policies: [1, 2, 1],
			..FIRST
		};
		let sizes = [LITTLE, FIRST, part];
		let mut going = leaves(circuits, &sizes, (&outputs, &names), &last, &block).unwrap();
		assert_eq!(going.runs(), [(1, 2), (2, 6)]);
		let mut made = Vec::new();
		while let Some((at, leaf)) = going.following().unwrap() {
			let size = &sizes[at];
			let tables = if size.rooted { TABLES } else { PART_TABLES };
			assert_eq!(leaf.tables.len(), tables);
			assert!(holds(&leaf.tables), "leaf {}", made.len());
			let rows: Vec<usize> = leaf
				.tables
				.iter()
				.map(|table| table.stated().rows)
				.collect();
			assert_eq!(rows, circuits.rows(size));
			made.push(leaf.said);
		}
		// The second ends with how far the chain has come: the
		// outputs as the block leaves them.
		let reach = Reach {
			height: 3,
			next: after.next(),
			outputs: after.root(),
			names: names.root(),
			tip: last.id(),
		};
		assert_eq!((made.len(), made[1][1]), (2, reach.hash()));
		// What each item takes: an input under a policy is one item,
		// with a row for each of its conditions and each of their
		// keys, and a signature for each key that signs.
		let through = Going::begin(&outputs, &names, 3, subsidy(3), &block).unwrap();
		let taken = through.taken().unwrap();
		assert_eq!(taken.len(), 8);
		assert_eq!((taken[2].policies, taken[2].signed), ([1, 2, 2], 1));
		assert_eq!((taken[3].policies, taken[3].signed), ([1, 2, 0], 0));
		assert_eq!((taken[2].input, taken[2].done, taken[2].output), (0, 1, 0));
		assert!(taken[4].policies == [0; 3] && taken[4].output == 1);
		// What a miner asks: the transaction, with the one that pays
		// the miner after it, is of those two leaves, and so is taken
		// where a block may have two. Its inputs under policies are
		// items of it, as its other inputs are.
		let chain = (&outputs, &names, &last);
		let held = room(circuits, &sizes, chain, &block[..1], Some(&block[1]), 2);
		assert_eq!(held, Ok(1));
		assert_eq!(planned(circuits, &sizes, chain, &block), Ok(vec![1, 2]));
		// A leaf that is rooted has none of them: and with no part
		// that has room for the keys, there is no leaf for it.
		let few = Size {
			policies: [1, 2, 0],
			..part
		};
		let sizes_few = [LITTLE, FIRST, few];
		let none = leaves(circuits, &sizes_few, (&outputs, &names), &last, &block);
		assert_eq!(none.err(), Some(Unfit::TooLarge));
		let rooted = Size {
			rooted: true,
			..part
		};
		let sizes_rooted = [LITTLE, rooted];
		let none = leaves(circuits, &sizes_rooted, (&outputs, &names), &last, &block);
		assert_eq!(none.err(), Some(Unfit::TooLarge));
		// And a block whose policies do not hold has no leaves: here,
		// a lock that is not opened.
		let mut closed = block.clone();
		closed[0].policies[1].shown[0] = Shown::Opened([8; 32]);
		let refused = leaves(circuits, &sizes, (&outputs, &names), &last, &closed);
		assert_eq!(refused.err(), Some(Unfit::Refused(Refused::Closed)));
	}

	#[test]
	fn leaf_policy_sizes() {
		// The sizes that a chain's leaves are of have room for an
		// input under a policy: and the part with room for
		// signatures, for one with as many keys signing as may, and
		// as many keys as four conditions may have.
		let circuits = circuits();
		let (mut outputs, names) = (Outputs::new(), Names::new());
		let lock = Policy(vec![vec![Condition::Lock(policy::lock(&[9; 32]))]]);
		let signer = key().public().hash();
		let signing = [4, 4, 4, 3];
		assert_eq!(signing.iter().sum::<u32>(), SIGNERS);
		let conditions = signing.map(|by| Condition::Signed {
			by,
			keys: vec![signer; KEYS],
		});
		let many = Policy(vec![conditions.to_vec()]);
		assert!(many.sound());
		let first = Transaction {
			outputs: vec![
				Output {
					key: lock.root(),
					amount: 1000,
					memo: [1; 20],
				},
				Output {
					key: many.root(),
					amount: subsidy(1) - 1000,
					memo: [1; 20],
				},
			],
			..Transaction::default()
		};
		outputs.apply(1, subsidy(1), [0; 32], &[first]).unwrap();
		let before = header(&outputs, &names, 1);
		let of = |spending: Transaction| {
			let block = [spending, reward(2)];
			planned(circuits, &SIZES, (&outputs, &names, &before), &block)
		};
		// One that no key signs for: the small part.
		let opened = |_: usize, _: &[u8; 32], _: &[u8; 32]| vec![Shown::Opened([9; 32])];
		let spend = Spend::of(&lock, 0, 1000, 0).unwrap();
		let small = under(vec![spend], vec![paid(1000, 2)], 0, &opened);
		assert_eq!(of(small), Ok(vec![0, 2]));
		// Fifteen keys signing, of 128: the part that has room for
		// signatures, and no other.
		let signed = |_: usize, id: &[u8; 32], _: &[u8; 32]| {
			let signs = Some((key().public(), key().sign(0, id)));
			let of = |by: u32| -> Vec<_> {
				let signers = (0..KEYS).map(|at| signs.clone().filter(|_| at < by as usize));
				signers.collect()
			};
			signing.map(|by| Shown::Signers(of(by))).to_vec()
		};
		let amount = subsidy(1) - 1000;
		let spend = Spend::of(&many, 0, amount, 1).unwrap();
		let large = under(vec![spend], vec![paid(amount, 2)], 0, &signed);
		assert!(large.signed());
		let block = [large.clone(), reward(2)];
		let through = Going::begin(&outputs, &names, 2, subsidy(2), &block);
		let taken = through.unwrap().taken().unwrap();
		assert_eq!(
			(taken[1].policies, taken[1].signed),
			([1, 4, 4 * KEYS], SIGNERS as usize)
		);
		assert!(taken[1].within(&SIZES[4].room()));
		assert_eq!(of(large), Ok(vec![0, 4]));
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn leaf_policy_tall_keys_proven() {
		// What the pool takes is to be such as a block is proven
		// with: or a miner that has it mines blocks that have no
		// proof, for as long as the pool holds it. An input under a
		// policy is one item, and lies in one part, with the way up
		// the key of each signer in it: so with as many keys signing
		// as may, each of the height 13, which is less than a key may
		// have. Either the pool does not take it, or the sizes that a
		// chain's leaves are of have room for it.
		use crate::pool::{self, Pool};
		let circuits = circuits();
		let tall = Secret::new(&[8; 32], 13);
		assert!(tall.public().height <= crate::signature::HEIGHT_MOST);
		let by = SIGNERS as usize;
		let policy_of = |secret: &Secret| {
			Policy(vec![vec![Condition::Signed {
				by: SIGNERS,
				keys: vec![secret.public().hash(); by],
			}]])
		};
		let (short, long) = (policy_of(key()), policy_of(&tall));
		assert!(short.sound() && long.sound());
		let amounts = [1000, subsidy(1) - 1000];
		let to = |policy: &Policy, amount: u64| Output {
			key: policy.root(),
			amount,
			memo: [1; 20],
		};
		let first = Transaction {
			outputs: vec![to(&short, amounts[0]), to(&long, amounts[1])],
			..Transaction::default()
		};
		let (mut outputs, names) = (Outputs::new(), Names::new());
		outputs.apply(1, subsidy(1), [0; 32], &[first]).unwrap();
		let before = header(&outputs, &names, 1);
		// A transaction that spends the output at `position` under
		// `policy`, with the key `secret` signing for each of its
		// keys, each time with another of its one-time keys while it
		// has them: and each a signature of that key.
		let spent = |secret: &Secret, policy: &Policy, position: usize| {
			let signed = |_: usize, id: &[u8; 32], _: &[u8; 32]| {
				let public = secret.public();
				let signer = |at: usize| {
					let signature = secret.sign(at as u32 % (1 << public.height), id);
					assert!(signature.verify(&public, id));
					Some((public, signature))
				};
				vec![Shown::Signers((0..by).map(signer).collect())]
			};
			let amount = amounts[position];
			let spend = Spend::of(policy, 0, amount, position as u64).unwrap();
			under(vec![spend], vec![paid(amount, 2)], 0, &signed)
		};
		// Whether a pool takes it, for the next block: and whether
		// the block of it, with what pays the miner after it, has
		// leaves.
		let fate = |spending: Transaction| {
			let mut pool = Pool::with_policy(pool::Policy::NONE);
			let took = pool.take(spending.clone(), (&outputs, &names), 2, 0);
			let block = [spending, reward(2)];
			let fit = planned(circuits, &SIZES, (&outputs, &names, &before), &block);
			(took.is_ok(), fit)
		};
		// With keys of the height 2, it is taken, and has them.
		let (took, fit) = fate(spent(key(), &short, 0));
		assert!(took && fit.is_ok(), "{:?}", (took, fit));
		// With keys of the height 13: not taken, or it has them.
		let (took, fit) = fate(spent(&tall, &long, 1));
		assert!(
			!took || fit.is_ok(),
			"the pool took a transaction that no block is proven with: {:?}",
			fit
		);
	}

	/// A key of `height` levels, and what signs for it with a leaf of
	/// its own: the tests' key is the lowest of its tree, at the left,
	/// and the hashes beside the way above that are of nothing that
	/// anyone holds. So it is made at no cost, where to make a key of
	/// twenty levels is to make a million one-time keys: and to a pool
	/// and to a proof it is a key as any other, each signature of
	/// which is the tests' key's with those hashes after its own.
	fn tall(
		height: usize,
	) -> (
		crate::signature::Public,
		impl Fn(u32, &[u8; 32]) -> crate::signature::Signature,
	) {
		let low = key().public();
		let above: Vec<[u8; 32]> = (low.height..height)
			.map(|level| [level as u8; 32])
			.collect();
		let root = crate::tree::climb(crate::hash::Domain::Key, &low.root, 0, &above);
		let public = crate::signature::Public {
			root,
			seed: low.seed,
			height,
		};
		let sign = move |leaf: u32, message: &[u8; 32]| {
			let mut signature = key().sign(leaf, message);
			signature.beside.extend(&above);
			signature
		};
		(public, sign)
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn leaf_policy_tallest_keys_most_signers_proven() {
		// The most that the rules let one input under a policy be, in
		// every way at once: as many conditions as a leaf may have,
		// each with as many keys as a condition may, as many of them
		// signing as may sign for a leaf, and each key as tall as a key
		// may be. It is one item, and lies in one part of a proof: so
		// either the pool does not take it, or the sizes that a chain's
		// leaves are of have room for it, in every table, and its
		// leaves are made. (Held to keys of the height 13 alone, the
		// rule could be mended to let fourteen sign: and with the
		// tallest keys there would still be no part for it.) And so
		// where the first condition is a channel's, whose keys sign as
		// the others do, and take the same rows.
		use crate::pool::{self, Pool};
		use crate::signature::HEIGHT_MOST;
		let circuits = circuits();
		let channel = [5; 32];
		// How many sign for each condition: all that may sign for a
		// leaf, shared out among them.
		let (leaf, most) = (CONDITIONS as u32, SIGNERS);
		let signing: Vec<u32> = (0..leaf)
			.map(|at| most / leaf + u32::from(at < most % leaf))
			.collect();
		assert_eq!(signing.iter().sum::<u32>(), SIGNERS);
		// The policy of one such leaf, whose keys are all the key of
		// the hash `key`: its first condition a channel's, if `bound`.
		let policy_of = |key: [u8; 32], bound: bool| {
			let keys = vec![key; KEYS];
			let condition = |(at, by): (usize, &u32)| match bound && at == 0 {
				true => Condition::Rebind {
					by: *by,
					keys: keys.clone(),
					channel,
				},
				false => Condition::Signed {
					by: *by,
					keys: keys.clone(),
				},
			};
			Policy(vec![signing.iter().enumerate().map(condition).collect()])
		};
		// Four outputs, each under one: of keys of the height 2 and of
		// the greatest height, with a channel's condition and without.
		let (short, tallest) = (tall(key().public().height), tall(HEIGHT_MOST));
		assert_eq!(short.0, key().public());
		let kinds = [
			(&short, false),
			(&short, true),
			(&tallest, false),
			(&tallest, true),
		];
		let policies = kinds.map(|(of, bound)| policy_of(of.0.hash(), bound));
		assert!(policies.iter().all(Policy::sound));
		let amount = subsidy(1) / 4;
		let under_each = |policy: &Policy| Output {
			key: policy.root(),
			amount,
			memo: [1; 20],
		};
		let first = Transaction {
			outputs: policies.iter().map(under_each).collect(),
			..Transaction::default()
		};
		let (mut outputs, names) = (Outputs::new(), Names::new());
		outputs.apply(1, subsidy(1), [0; 32], &[first]).unwrap();
		let before = header(&outputs, &names, 1);
		// The transaction that spends the output at `position` by its
		// leaf: the first keys of each condition signing, as many as it
		// asks. A channel's sign the channel, the outputs and the
		// state, which is nothing, each with its first leaf: the
		// others, the transaction's id, with the second.
		let spent = |position: usize| {
			let ((public, sign), bound) = kinds[position];
			let signed = |_: usize, id: &[u8; 32], cover: &[u8; 32]| {
				let shown = |(at, by): (usize, &u32)| {
					let (leaf, message) = match bound && at == 0 {
						true => (0, policy::rebind(&channel, cover, 0)),
						false => (1, *id),
					};
					let signer = |key: usize| {
						let signs = || (*public, sign(leaf, &message));
						(key < *by as usize).then(signs)
					};
					Shown::Signers((0..KEYS).map(signer).collect())
				};
				signing.iter().enumerate().map(shown).collect()
			};
			let spend = Spend::of(&policies[position], 0, amount, position as u64).unwrap();
			let covered = u32::from(bound);
			under(vec![spend], vec![paid(amount, 2)], covered, &signed)
		};
		// Whether a pool takes it, for the next block: and whether the
		// block of it, with what pays the miner after it, has leaves
		// that are made, each of the size that was planned for it.
		let fate = |spending: Transaction| {
			let mut pool = Pool::with_policy(pool::Policy::NONE);
			let took = pool.take(spending.clone(), (&outputs, &names), 2, 0);
			let block = [spending, reward(2)];
			let made = || {
				let state = (&outputs, &names);
				let mut going = leaves(circuits, &SIZES, state, &before, &block)?;
				let mut made = 0;
				while going.following()?.is_some() {
					made += 1;
				}
				Ok::<usize, Unfit>(made)
			};
			(took.is_ok(), made())
		};
		// With keys of the height 2, each is taken, and has them.
		for position in [0, 1] {
			let (took, made) = fate(spent(position));
			assert!(took && made.is_ok(), "{:?}", (position, took, made));
		}
		// With the tallest: not taken, or it has them. Without a
		// channel's condition, and with one.
		let fates = [2, 3].map(|position| fate(spent(position)));
		assert!(
			fates.iter().all(|(took, made)| !took || made.is_ok()),
			"the pool took an input under a policy that is all that the rules allow ({} signing, \
			 of {} keys of the height {}), and no block is proven with it: whether it was taken, \
			 and its leaves, without a channel's condition and with one: {:?}",
			SIGNERS,
			CONDITIONS * KEYS,
			HEIGHT_MOST,
			fates
		);
	}

	/// Proves the block of `transactions` after a chain of two blocks
	/// as a leaf of the size `size`, wraps it, and checks both: with
	/// what each took told of.
	fn wrapped(
		circuits: &Circuits,
		nodes: &Nodes,
		name: &str,
		size: &Size,
		transactions: &[Transaction],
	) {
		let template = Commitment::proven(0, 2, 124);
		let (chain, last) = chain(network(circuits.work));
		let began = Instant::now();
		let leaf = gather(
			circuits,
			size,
			(chain.outputs(), &Names::new()),
			&last,
			transactions,
		)
		.unwrap()
		.expect("a leaf of that size");
		let gathered = began.elapsed();
		let began = Instant::now();
		let proof = prove(circuits, &template, size, &leaf, &mut Vec::new());
		println!(
			"{name}: gathered in {gathered:.2?}, proven in {:.2?}, an opening of {} bytes",
			began.elapsed(),
			proof.opening.size()
		);
		let programs = circuits.programs(&template, size);
		assert!(verify(
			circuits,
			&template,
			size,
			programs.as_ref(),
			&leaf.said,
			&proof
		));
		let other = [leaf.said[1], leaf.said[0]];
		assert!(!verify(
			circuits,
			&template,
			size,
			programs.as_ref(),
			&other,
			&proof
		));
		// The wrap: a node, which states the set that it is given, and
		// where the leaf begins and ends.
		let said = crate::payments::public(&leaf.said);
		let stated = circuits.stated(size, &said);
		let kind = Circuits::kind(&template, &stated, programs);
		let shape = nodes.wrap(&kind, None).expect("the tables of a wrap");
		let wrap = nodes.name(&shape);
		let set = Set::new(5, &[wrap]);
		let began = Instant::now();
		let made = nodes
			.wrap(&kind, Some((&proof, &set.root())))
			.expect("a wrap of the proof");
		let (machine, hashes) = made.used();
		println!(
			"  its wrap takes {machine} rows of the machine and {hashes} of hashing: made in {:.2?}",
			began.elapsed()
		);
		assert!(
			made.log_rows() == (19, 16),
			"a wrap that is more than a node"
		);
		let began = Instant::now();
		let (proof, name) = nodes.prove(&made);
		assert_eq!(name, wrap);
		println!(
			"  the wrap proven in {:.2?}, an opening of {} bytes",
			began.elapsed(),
			proof.opening.size()
		);
		let states = Said {
			set: set.root(),
			begin: leaf.said[0],
			end: leaf.said[1],
		};
		let began = Instant::now();
		assert!(nodes.verify(&name, &states, &proof));
		println!("  checked in {:.2?}", began.elapsed());
		let other = Said {
			end: leaf.said[0],
			..states
		};
		assert!(!nodes.verify(&name, &other, &proof));
	}

	#[test]
	#[ignore = "slow: proves blocks as leaves at the level of the chain, and wraps them"]
	fn leaf_wrapped() {
		let circuits = Circuits::new(&Params::MAIN);
		let nodes = Nodes::new(Commitment::proven(0, 2, 124), 19, 16, 5);
		wrapped(
			&circuits,
			&nodes,
			"a block of a reward",
			&SIZES[0],
			&[reward(3)],
		);
		let spends = [spending(&[0, 1], subsidy(1)), reward(3)];
		wrapped(
			&circuits,
			&nodes,
			"a block of two inputs",
			&SIZES[1],
			&spends,
		);
	}
}
