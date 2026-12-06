//! A block's proof as a leaf of the chain's proof: all of the block in
//! one proof, held together by its root ([`crate::items`]), of one of
//! a few sizes, and stating two hashes and no more.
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
//! program of its own, and a wrap of its own.

use crate::argument::{self, Proof, Stated, Timed, commit_programs_of};
use crate::block;
use crate::chain::{reached, subsidy};
use crate::circuit::Circuit;
use crate::commit::Params as Commitment;
use crate::hash::Digest;
use crate::header::Header;
use crate::items::{Item, Kind, Rooted, rooted};
use crate::logic::Refused;
use crate::node;
use crate::outputs::Outputs;
use crate::payment::Transaction;
use crate::payments::{self, Filled, public};
use crate::signed;
use crate::transcript::Transcript;
use crate::work::{self, Params, WINDOWS};
use crate::worked::Work;

/// What the transcript of a leaf's proof begins from.
const LABEL: &[u8] = b"tabminer: a block, rooted";

/// How many tables a leaf has.
pub const TABLES: usize = 15;

/// A size of leaf: how many rows each table has that is not always of
/// one size, as a power of two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
	pub chains: usize,
	pub signed: usize,
	pub head: usize,
	pub input: usize,
	pub output: usize,
	pub done: usize,
	pub climbs: usize,
	pub changes: usize,
	pub compressions: usize,
}

/// The sizes that a chain's leaves are of. The first is for a block
/// that spends nothing: what it is given, paid out in an output or
/// two. The second has room for fifteen inputs.
pub const SIZES: [Size; 2] = [
	Size {
		chains: 0,
		signed: 0,
		head: 1,
		input: 0,
		output: 2,
		done: 2,
		climbs: 0,
		changes: 8,
		compressions: 10,
	},
	Size {
		chains: 14,
		signed: 4,
		head: 4,
		input: 4,
		output: 5,
		done: 6,
		climbs: 9,
		changes: 12,
		compressions: 16,
	},
];

/// The circuits of every table of a leaf, and the text's program.
pub struct Circuits {
	pub root: Item,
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
			payments: payments::Circuits::new(),
			signed: signed::circuit_of(crate::items::SIGNED, false),
			block: block::Circuits::new(work),
			work: *work,
		}
	}

	/// The circuits of a leaf's tables, in their order: the root's
	/// first.
	pub fn order(&self) -> [&Circuit; TABLES] {
		let (of, block) = (&self.payments, &self.block);
		[
			&self.root.circuit,
			&of.chains,
			&self.signed,
			&of.head.circuit,
			&of.input.circuit,
			&of.output.circuit,
			&of.done.circuit,
			&of.climbs,
			&of.changes,
			&block.text,
			&block.text,
			&block.items,
			&block.steps,
			&block.mixing,
			&of.compressions,
		]
	}

	/// How many rows each table of a leaf of the size `size` has, as a
	/// power of two, in their order.
	pub fn rows(&self, size: &Size) -> [usize; TABLES] {
		let log = |count: u32| count.next_power_of_two().trailing_zeros() as usize;
		let steps = 2 * self.work.reads * self.work.steps;
		[
			0,
			size.chains,
			size.signed,
			size.head,
			size.input,
			size.output,
			size.done,
			size.climbs,
			size.changes,
			WINDOWS.trailing_zeros() as usize,
			self.work.log_cache as usize,
			log(2 * self.work.reads),
			log(steps),
			log(self.work.reads),
			size.compressions,
		]
	}

	/// What is said of the tables of a leaf of the size `size`, to
	/// whoever checks its proof: when it states `said`, as the public
	/// values of its root.
	pub fn stated<'a>(&'a self, size: &Size, said: &'a [u32]) -> Vec<Stated<'a>> {
		let tables = self.order().into_iter().zip(self.rows(size)).enumerate();
		tables
			.map(|(at, (circuit, rows))| Stated {
				circuit,
				rows,
				public: if at == 0 { said } else { &[] },
			})
			.collect()
	}

	/// The root of the commitment to the programs of a leaf of the size
	/// `size`, proven with `template`: which is the text's, and goes by
	/// the size.
	pub fn programs(&self, template: &Commitment, size: &Size) -> Digest {
		let said = [0; 16];
		let programs = [&self.block.program[..], &self.block.cache[..]];
		commit_programs_of(template, &self.stated(size, &said), &programs).root()
	}

	/// The kind of leaf that one of the size `size` is, for whoever
	/// wraps it ([`node::Nodes::wrap`]): `stated` is what is said of
	/// its tables, and `programs` the root of its programs.
	pub fn kind<'a>(
		template: &'a Commitment,
		stated: &'a [Stated<'a>],
		programs: Digest,
	) -> node::Leaf<'a> {
		node::Leaf {
			template,
			stated,
			programs: Some(programs),
			state: Transcript::new(LABEL).state(),
		}
	}
}

/// A leaf, gathered: the rows of its tables, and what it states.
pub struct Leaf<'a> {
	pub tables: Vec<Filled<'a>>,
	/// The hashes of how far the chain had come, and has.
	pub said: [Digest; 2],
}

/// Gathers the block of `transactions` after the header `before`, when
/// the outputs before it are `outputs`, as a leaf of the size `size`.
/// There is none if the block is more than a leaf of that size holds;
/// and a block that is refused is not gathered.
pub fn gather<'a>(
	circuits: &'a Circuits,
	size: &Size,
	outputs: &Outputs,
	before: &Header,
	transactions: &[Transaction],
) -> Result<Option<Leaf<'a>>, Refused> {
	let height = before.height.checked_add(1).ok_or(Refused::Height)?;
	let mut after = outputs.clone();
	let mut of = payments::Block::gather(&mut after, height, subsidy(height), transactions)?;
	// The work of the header before, and the root that holds all of
	// it to how far the chain had come.
	let came = reached(before, outputs);
	let mut worked = Work::new(circuits.work);
	let seed = work::seed(&before.work(), &before.nonce);
	let mix = worked.push(circuits.work.mask_at(before.height), &seed);
	let mut asked = of.asked_bare();
	asked.append(&worked.asked);
	let rooted_of = Rooted {
		came: &came,
		before,
		mix: &mix,
		last: &of.ends.logic[1],
		kept: &of.ends.kept[1],
		signed: of.said().signed,
	};
	let (row, said) = rooted(&rooted_of, &circuits.work, &mut asked);
	// Each table, of the rows that the size says: at the least.
	let (pay, block) = (&circuits.payments, &circuits.block);
	of.signatures.at_least(size.signed);
	of.signatures.chains.at_least(size.chains);
	let mut climbs = of.logic.climbs.clone();
	climbs.append(&of.signatures.climbs);
	climbs.at_least(size.climbs);
	let mut changes = of.doing.changes.clone();
	changes.append(&of.signatures.changes);
	changes.at_least(size.changes);
	asked.at_least(size.compressions);
	let mut root = Filled::new(&circuits.root.circuit, circuits.root.rows(&[row], 0));
	root.public = said;
	let mut text = Filled::new(&block.text, worked.text());
	text.program = &block.program;
	let mut cache = Filled::new(&block.text, worked.cache());
	cache.program = &block.cache;
	let tables = vec![
		root,
		Filled::new(&pay.chains, of.signatures.chains.rows(&pay.chains)),
		Filled::new(&circuits.signed, of.signatures.rows(&circuits.signed)),
		Filled::new(
			&pay.head.circuit,
			pay.head.rows(&of.logic.rows[0], size.head),
		),
		Filled::new(
			&pay.input.circuit,
			pay.input.rows(&of.logic.rows[1], size.input),
		),
		Filled::new(
			&pay.output.circuit,
			pay.output.rows(&of.logic.rows[2], size.output),
		),
		Filled::new(&pay.done.circuit, pay.done.rows(&of.doing.rows, size.done)),
		Filled::new(&pay.climbs, climbs.rows(&pay.climbs)),
		Filled::new(&pay.changes, changes.rows(&pay.changes)),
		text,
		cache,
		Filled::new(&block.items, worked.items(&block.items)),
		Filled::new(&block.steps, worked.steps(&block.steps)),
		Filled::new(&block.mixing, worked.mixing(&block.mixing)),
		Filled::new(&pay.compressions, asked.rows(&pay.compressions)),
	];
	// It is a leaf of that size if no table is of more rows than the
	// size has for it.
	let rows = tables.iter().map(|table| table.stated().rows);
	if !rows.eq(circuits.rows(size)) {
		return Ok(None);
	}
	let stated = came.after(before.id(), after.next(), after.root());
	let said = [came.hash(), stated.hash()];
	debug_assert!(tables[0].public == public(&said));
	Ok(Some(Leaf { tables, said }))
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
	let programs = [&circuits.block.program[..], &circuits.block.cache[..]];
	let programs = commit_programs_of(template, &stated, &programs);
	let mut transcript = Transcript::new(LABEL);
	argument::prove_timed(template, &made, Some(&programs), &mut transcript, timed)
}

/// Whether `proof` is a proof of a leaf of the size `size` that states
/// `said`: when `programs` is the root of the programs of such a leaf
/// ([`Circuits::programs`]).
pub fn verify(
	circuits: &Circuits,
	template: &Commitment,
	size: &Size,
	programs: &Digest,
	said: &[Digest; 2],
	proof: &Proof,
) -> bool {
	let said = public(said);
	let stated = circuits.stated(size, &said);
	let mut transcript = Transcript::new(LABEL);
	argument::verify(template, &stated, Some(programs), proof, &mut transcript)
}

#[cfg(test)]
mod test {
	use crate::chain::{Chain, Network, reached, subsidy};
	use crate::circuit::{Table, balanced};
	use crate::commit::Params as Commitment;
	use crate::header::Header;
	use crate::leaf::{Circuits, SIZES, Size, TABLES, gather, prove, verify};
	use crate::logic::Refused;
	use crate::node::{Nodes, Said, Set};
	use crate::outputs::Outputs;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::payments::Filled;
	use crate::signature::Secret;
	use crate::target::{Schedule, Target};
	use crate::work::Params;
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
		chains: 0,
		signed: 0,
		head: 1,
		input: 0,
		output: 1,
		done: 1,
		climbs: 0,
		changes: 6,
		compressions: 7,
	};
	const ROOM: Size = Size {
		chains: 11,
		signed: 0,
		head: 1,
		input: 0,
		output: 1,
		done: 2,
		climbs: 5,
		changes: 8,
		compressions: 10,
	};

	fn network(work: Params) -> Network {
		Network {
			began: 1_000_000,
			named: [0xaa; 32],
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
		tables.iter().all(|table| table.broken().is_none()) && balanced(&tables)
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
			let leaf = gather(circuits, &size, outputs, &last, &transactions)
				.unwrap()
				.unwrap();
			assert_eq!(leaf.tables.len(), TABLES);
			assert!(holds(&leaf.tables));
			let order = circuits.order();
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
			let came = reached(&last, outputs);
			let mut after = outputs.clone();
			after.apply(3, subsidy(3), [0; 32], &transactions).unwrap();
			let reach = came.after(last.id(), after.next(), after.root());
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
			gather(circuits, size, outputs, &last, transactions).map(|leaf| leaf.is_some())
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
		// What is said of a leaf's tables goes by its size, and the
		// root alone states anything.
		let said = [7u32; 16];
		let stated = circuits.stated(&ROOM, &said);
		assert_eq!(stated.len(), TABLES);
		assert_eq!((stated[0].public, stated[0].rows), (&said[..], 0));
		assert!(stated[1..].iter().all(|stated| stated.public.is_empty()));
		let _ = Outputs::new();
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
		let leaf = gather(circuits, size, chain.outputs(), &last, transactions)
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
			circuits, &template, size, &programs, &leaf.said, &proof
		));
		let other = [leaf.said[1], leaf.said[0]];
		assert!(!verify(
			circuits, &template, size, &programs, &other, &proof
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
